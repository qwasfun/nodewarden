import type { Env, User } from '../types';
import { KV_MAX_OBJECT_BYTES, deleteBlobObject, getAttachmentObjectKey, getBlobObject, getBlobStorageKind, putBlobObject } from './blob-store';
import { BACKUP_SETTINGS_CONFIG_KEY, normalizeImportedBackupSettingsValue } from './backup-config';
import { YUBICO_BOOTSTRAP_CLAIM_CONFIG_KEY } from './yubico-config';
import {
  BACKUP_SEND_COLUMNS,
  backupSendFile,
  type BackupManifestAttachmentBlob,
  type BackupPayload,
  isSafeBackupAttachmentBlobName,
  parseBackupArchive,
  validateBackupPayloadContents,
} from './backup-archive';

// CONTRACT:
// Restore is intentionally whitelist-based. Old backups may contain retired
// fields, but only the columns listed here are imported. Keep this file in sync
// with src/services/backup-archive.ts whenever backup contents change.
//
// WHEN CHANGING THIS:
// - Update BackupTableName, BACKUP_TABLES, reset statements, prepared payloads,
//   shadow-table count validation, insert column lists, and frontend import
//   count types together.
// - Do not import users.api_key, even if an older backup contains it.
// - Do not import, clear, or replace runtime authentication state such as
//   devices, sessions, auth requests, or remembered 2FA device tokens.
type SqlRow = Record<string, string | number | null>;
type BackupTableName =
  | 'config'
  | 'users'
  | 'domain_settings'
  | 'user_revisions'
  | 'webauthn_credentials'
  | 'folders'
  | 'ciphers'
  | 'sends'
  | 'attachments';

const BACKUP_TABLES: BackupTableName[] = [
  'config',
  'users',
  'domain_settings',
  'user_revisions',
  'webauthn_credentials',
  'folders',
  'ciphers',
  'attachments',
  'sends',
];

function shadowTableName(table: BackupTableName): string {
  return `${table}__restore`;
}

export interface BackupImportResultBody {
  object: 'instance-backup-import';
  imported: {
    config: number;
    users: number;
    domainSettings: number;
    userRevisions: number;
    webauthnCredentials: number;
    folders: number;
    ciphers: number;
    attachments: number;
    attachmentFiles: number;
    sends: number;
    sendFiles: number;
  };
  skipped: {
    reason: string | null;
    attachments: number;
    items: Array<{
      kind: 'attachment';
      path: string;
      sizeBytes: number;
    }>;
  };
}

export interface BackupImportExecutionResult {
  result: BackupImportResultBody;
  auditActorUserId: string | null;
}

async function queryRows(db: D1Database, sql: string, ...values: unknown[]): Promise<SqlRow[]> {
  const response = await db.prepare(sql).bind(...values).all<SqlRow>();
  return (response.results || []).map((row) => ({ ...row }));
}

async function getTableCreateSql(db: D1Database, table: BackupTableName): Promise<string> {
  const row = await db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?")
    .bind(table)
    .first<{ sql: string | null }>();
  const sql = String(row?.sql || '').trim();
  if (!sql) {
    throw new Error(`Restore shadow schema is missing table definition for ${table}`);
  }
  return sql;
}

function buildShadowTableCreateSql(createSql: string, table: BackupTableName): string {
  const tablePattern = new RegExp(`^CREATE TABLE(?:\\s+IF NOT EXISTS)?\\s+(?:\"${table}\"|${table})(?=\\s*\\()`, 'i');
  let next = createSql.replace(tablePattern, `CREATE TABLE "${shadowTableName(table)}"`);
  if (next === createSql) {
    throw new Error(`Restore shadow schema could not rewrite CREATE TABLE statement for ${table}`);
  }
  for (const currentTable of BACKUP_TABLES) {
    const referencePattern = new RegExp(`\\bREFERENCES\\s+(?:\"${currentTable}\"|${currentTable})(?=\\s*\\()`, 'gi');
    next = next.replace(
      referencePattern,
      `REFERENCES "${shadowTableName(currentTable)}"`
    );
  }
  return next;
}

function dropRestoreTables(db: D1Database): D1PreparedStatement[] {
  const statements = BACKUP_TABLES.slice().reverse()
    .map((table) => db.prepare(`DROP TABLE IF EXISTS ${shadowTableName(table)}`));
  statements.push(db.prepare('DROP TABLE IF EXISTS vault_versions__restore'));
  return statements;
}

// Local uploads and remote jobs share the shadow tables. Acquire ownership in
// the same batch that clears stale staging data. Expire abandoned jobs after
// ten minutes, matching the remote runner's lease.
const RESTORE_LEASE_SECONDS = 600;
async function acquireRestore(db: D1Database, replaceExisting: boolean): Promise<string> {
  const token = crypto.randomUUID();
  try {
    await db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS restore_guard (
        slot INTEGER PRIMARY KEY, token TEXT NOT NULL, expires INTEGER NOT NULL,
        owned INTEGER NOT NULL DEFAULT 1 CONSTRAINT restore_owner CHECK (owned = 1),
        unchanged INTEGER NOT NULL DEFAULT 1 CONSTRAINT restore_target_unchanged CHECK (unchanged = 1)
      )`),
      db.prepare('DELETE FROM restore_guard WHERE expires <= unixepoch()'),
      db.prepare('INSERT INTO restore_guard (slot, token, expires) VALUES (1, ?, unixepoch() + ?)')
        .bind(token, RESTORE_LEASE_SECONDS),
      ...dropRestoreTables(db),
      ...(replaceExisting ? [db.prepare(`CREATE TABLE vault_versions__restore AS ${VAULT_VERSIONS}`)] : []),
    ]);
  } catch (error) {
    if (String(error).includes('restore_guard.slot')) throw new Error('Another backup restore is already in progress');
    throw error;
  }
  return token;
}

function renewRestore(db: D1Database, token: string): D1PreparedStatement {
  return db.prepare('UPDATE restore_guard SET owned = (token = ?), expires = unixepoch() + ?')
    .bind(token, RESTORE_LEASE_SECONDS);
}

async function releaseRestore(db: D1Database, token: string): Promise<void> {
  await db.batch([renewRestore(db, token), ...dropRestoreTables(db), db.prepare('DROP TABLE restore_guard')]);
}

async function createShadowTables(db: D1Database): Promise<void> {
  const createStatements: D1PreparedStatement[] = [];
  for (const table of BACKUP_TABLES) {
    const createSql = await getTableCreateSql(db, table);
    createStatements.push(db.prepare(buildShadowTableCreateSql(createSql, table)));
  }
  await db.batch(createStatements);
}

async function validateShadowTableCounts(
  db: D1Database,
  expectedCounts: Partial<Record<BackupTableName, number>>
): Promise<void> {
  await Promise.all(BACKUP_TABLES.map(async (table) => {
    const expected = expectedCounts[table] ?? 0;
    const row = await db.prepare(`SELECT COUNT(*) AS count FROM ${shadowTableName(table)}`).first<{ count: number }>();
    const actual = Number(row?.count || 0);
    if (actual !== expected) {
      throw new Error(`Restore shadow validation failed for ${table}: expected ${expected}, received ${actual}`);
    }
  }));
}

// Older backups have no Send table. Backups made without attachments also
// omit file Sends. Keep those live rows in the same guarded swap, but only
// when their original owner and wrapped vault key can be carried forward.
async function stageExcludedSends(db: D1Database, payload: BackupPayload): Promise<number> {
  if (payload.db.sends && payload.manifest.includes.attachments) return 0;
  const condition = payload.db.sends ? 'WHERE s.type = 1' : '';
  const counts = await db.prepare(`SELECT COUNT(*) AS total, COUNT(restored.id) AS compatible
    FROM sends s JOIN users u ON u.id = s.user_id
    LEFT JOIN users__restore restored ON restored.id = u.id AND restored.key = u.key
    ${condition}`).first<{ total: number; compatible: number }>();
  if (!counts?.total) return 0;
  if (counts.compatible !== counts.total) {
    throw new Error('Backup replacement aborted because existing Sends cannot be preserved for the restored accounts');
  }
  await db.prepare(`INSERT INTO sends__restore SELECT s.* FROM sends s ${condition}`).run();
  return counts.total;
}

const FRESH_REQUIRED = 'Backup import requires a fresh instance with no vault or send data';
// Keep this compound query within D1's five-term limit. Attachments have
// no revision column, so include their metadata in the comparison.
const VAULT_VERSIONS = `
  SELECT 'cipher' AS kind, id, updated_at AS version FROM ciphers
  UNION ALL SELECT 'folder', id, updated_at FROM folders
  UNION ALL SELECT 'send', id, updated_at FROM sends
  UNION ALL SELECT 'attachment', id, json_array(cipher_id, file_name, size, size_name, key) FROM attachments
  UNION ALL SELECT 'user', u.id, json_array(u.updated_at, r.revision_date)
    FROM users u LEFT JOIN user_revisions r ON r.user_id = u.id`;

async function swapShadowTablesIntoPlace(db: D1Database, replaceExisting: boolean, token: string): Promise<void> {
  // The check and destructive writes must share one D1 batch. A failed CHECK
  // rolls back the entire batch before any live data can be lost.
  const unchanged = replaceExisting
    ? `NOT EXISTS (SELECT * FROM (${VAULT_VERSIONS}) EXCEPT SELECT * FROM vault_versions__restore)
       AND NOT EXISTS (SELECT * FROM vault_versions__restore EXCEPT SELECT * FROM (${VAULT_VERSIONS}))`
    : `NOT EXISTS (SELECT 1 FROM ciphers) AND NOT EXISTS (SELECT 1 FROM folders)
       AND NOT EXISTS (SELECT 1 FROM sends) AND NOT EXISTS (SELECT 1 FROM attachments)`;
  const statements = [
    renewRestore(db, token),
    db.prepare(`UPDATE restore_guard SET unchanged = ${unchanged}`),
    ...buildResetImportTargetStatements(db),
  ];
  for (const table of BACKUP_TABLES) {
    statements.push(db.prepare(`INSERT INTO ${table} SELECT * FROM ${shadowTableName(table)}`));
  }
  try {
    await db.batch(statements);
  } catch (error) {
    if (String(error).includes('restore_target_unchanged')) {
      throw new Error(replaceExisting ? 'Vault changed during backup restore. Please retry.' : FRESH_REQUIRED);
    }
    throw error;
  }
}

async function ensureImportTargetIsFresh(db: D1Database): Promise<void> {
  const counts = await Promise.all([
    db.prepare('SELECT COUNT(*) AS count FROM ciphers').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM folders').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM attachments').first<{ count: number }>(),
    db.prepare('SELECT COUNT(*) AS count FROM sends').first<{ count: number }>(),
  ]);
  const total = counts.reduce((sum, row) => sum + Number(row?.count || 0), 0);
  if (total > 0) {
    throw new Error(FRESH_REQUIRED);
  }
}

function buildResetImportTargetStatements(db: D1Database): D1PreparedStatement[] {
  return [
    'DELETE FROM sends',
    'DELETE FROM attachments',
    'DELETE FROM ciphers',
    'DELETE FROM folders',
    'DELETE FROM webauthn_credentials',
    'DELETE FROM domain_settings',
    'DELETE FROM user_revisions',
    'DELETE FROM users',
    'DELETE FROM config',
  ].map((sql) => db.prepare(sql));
}

async function collectCurrentBlobKeys(db: D1Database): Promise<Set<string>> {
  const keys = new Set<string>();
  const attachmentRows = await queryRows(
    db,
    `SELECT a.id, a.cipher_id
     FROM attachments a
     INNER JOIN ciphers c ON c.id = a.cipher_id`
  );
  for (const row of attachmentRows) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    keys.add(getAttachmentObjectKey(cipherId, attachmentId));
  }
  for (const row of await queryRows(db, 'SELECT id, data FROM sends WHERE type = 1')) {
    keys.add(backupSendFile(row).blobName);
  }
  return keys;
}

const KV_BLOB_SKIP_REASON = 'Cloudflare KV object size limit (25 MB)';
const BLOB_STORAGE_UNAVAILABLE_SKIP_REASON = 'Attachment storage is not configured';
const ATTACHMENT_RESTORE_FAILED_REASON = 'Some attachments could not be restored and were skipped';

interface BackupImportSkipSummary {
  reason: string | null;
  attachments: number;
  items: Array<{
    kind: 'attachment';
    path: string;
    sizeBytes: number;
  }>;
}

interface PreparedBackupImportPayload {
  payload: BackupPayload;
  skipped: BackupImportSkipSummary;
}

interface AttachmentRestoreResult {
  imported: number;
  skippedRows: SqlRow[];
  skipped: BackupImportSkipSummary;
}

interface RemoteAttachmentSource {
  loadAttachment(blobName: string): Promise<Uint8Array | null>;
}

export interface BackupRestoreProgressEvent {
  source: 'local' | 'remote';
  step: string;
  fileName: string;
  stageTitle: string;
  stageDetail: string;
  replaceExisting: boolean;
  done?: boolean;
  ok?: boolean;
  error?: string | null;
}

export type BackupRestoreProgressReporter = (event: BackupRestoreProgressEvent) => Promise<void> | void;

function attachmentRowKey(row: SqlRow): string {
  const attachmentId = String(row.id || '').trim();
  const cipherId = String(row.cipher_id || '').trim();
  return `${cipherId}/${attachmentId}`;
}

function cloneRows(rows: SqlRow[]): SqlRow[] {
  return rows.map((row) => ({ ...row }));
}

function normalizeAccountPasskeyPurpose(value: unknown): 'login' | 'twoFactor' {
  return value == null ? 'login' : String(value).trim() === 'twoFactor' ? 'twoFactor' : 'login';
}

function upsertConfigRow(rows: SqlRow[], key: string, value: string): SqlRow[] {
  let replaced = false;
  const nextRows = rows.map((row) => {
    if (String(row.key || '').trim() !== key) return { ...row };
    replaced = true;
    return { ...row, key, value };
  });
  if (!replaced) {
    nextRows.push({ key, value });
  }
  return nextRows;
}

async function prepareImportedConfigRows(
  env: Env,
  configRows: SqlRow[],
  userRows: SqlRow[]
): Promise<SqlRow[]> {
  let nextConfigRows = cloneRows(configRows || []).filter(
    (row) => String(row.key || '').trim() !== YUBICO_BOOTSTRAP_CLAIM_CONFIG_KEY
  );
  const rawBackupSettings = nextConfigRows.find((row) => String(row.key || '').trim() === BACKUP_SETTINGS_CONFIG_KEY);
  const normalizedBackupSettings = await normalizeImportedBackupSettingsValue(
    typeof rawBackupSettings?.value === 'string' ? rawBackupSettings.value : null,
    env,
    userRows.map((row) => ({
      id: String(row.id || '').trim(),
      publicKey: typeof row.public_key === 'string' ? row.public_key : null,
      role: String(row.role || '').trim() as User['role'],
      status: String(row.status || '').trim() as User['status'],
    })),
    'UTC'
  );
  if (normalizedBackupSettings !== null) {
    nextConfigRows = upsertConfigRow(nextConfigRows, BACKUP_SETTINGS_CONFIG_KEY, normalizedBackupSettings);
  }
  nextConfigRows = upsertConfigRow(nextConfigRows, 'registered', 'true');
  return nextConfigRows;
}

async function importPreparedBackupRows(db: D1Database, payload: BackupPayload['db'], env: Env): Promise<BackupPayload['db']> {
  const preparedDb: BackupPayload['db'] = {
    config: await prepareImportedConfigRows(env, payload.config || [], payload.users || []),
    users: cloneRows(payload.users || []).map((row) => ({
      ...row,
      verify_devices: row.verify_devices ?? 0,
      yubikey_nfc: row.yubikey_nfc ?? 0,
    })),
    domain_settings: cloneRows(payload.domain_settings || []),
    user_revisions: cloneRows(payload.user_revisions || []),
    webauthn_credentials: cloneRows(payload.webauthn_credentials || []).map((row) => ({
      ...row,
      purpose: normalizeAccountPasskeyPurpose(row.purpose),
    })),
    folders: cloneRows(payload.folders || []),
    ciphers: cloneRows(payload.ciphers || []).map((row) => ({
      ...row,
      archived_at: row.archived_at ?? null,
    })),
    attachments: cloneRows(payload.attachments || []),
    sends: cloneRows(payload.sends || []),
  };
  await importBackupRows(db, preparedDb);
  return preparedDb;
}

function prepareImportPayloadForTarget(env: Env, payload: BackupPayload, files: Record<string, Uint8Array>): PreparedBackupImportPayload {
  const storageKind = getBlobStorageKind(env);
  if (storageKind === 'r2') {
    return {
      payload,
      skipped: {
        reason: null,
        attachments: 0,
        items: [],
      },
    };
  }

  if (storageKind === null) {
    const skippedItems = (payload.db.attachments || []).map((row) => {
      const cipherId = String(row.cipher_id || '').trim();
      const attachmentId = String(row.id || '').trim();
      return {
        kind: 'attachment' as const,
        path: `attachments/${cipherId}/${attachmentId}.bin`,
        sizeBytes: Number(row.size || 0) || 0,
      };
    });

    const result = {
      payload: {
        ...payload,
        db: {
          ...payload.db,
          attachments: [],
        },
      },
      skipped: {
        reason: skippedItems.length ? BLOB_STORAGE_UNAVAILABLE_SKIP_REASON : null,
        attachments: skippedItems.length,
        items: skippedItems,
      },
    };
    return result;
  }

  const oversizedAttachmentPaths = new Set<string>();
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const entry of Object.keys(files)) {
    if (!entry.endsWith('.bin')) continue;
    const sizeBytes = files[entry].byteLength;
    if (sizeBytes <= KV_MAX_OBJECT_BYTES) continue;
    if (entry.startsWith('attachments/')) {
      oversizedAttachmentPaths.add(entry);
      skippedItems.push({ kind: 'attachment', path: entry, sizeBytes });
    }
  }

  const nextAttachments = (payload.db.attachments || []).filter((row) => {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) return false;
    return !oversizedAttachmentPaths.has(`attachments/${cipherId}/${attachmentId}.bin`);
  });

  const nextPayload: BackupPayload = {
    ...payload,
    db: {
      ...payload.db,
      attachments: nextAttachments,
    },
  };

  const needsKvBlobStorage = nextAttachments.length > 0;

  if (needsKvBlobStorage && !env.ATTACHMENTS_KV) {
    throw new Error('Backup restore requires ATTACHMENTS_KV when using KV blob storage');
  }

  const result = {
    payload: nextPayload,
    skipped: {
      reason: skippedItems.length ? KV_BLOB_SKIP_REASON : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
  return result;
}

function buildInsertStatements(db: D1Database, table: string, columns: string[], rows: SqlRow[], upsert = false): D1PreparedStatement[] {
  if (!rows.length) return [];
  const placeholders = `(${columns.map(() => '?').join(', ')})`;
  const sql = `INSERT ${upsert ? 'OR REPLACE ' : ''}INTO ${table} (${columns.join(', ')}) VALUES ${placeholders}`;
  return rows.map((row) => db.prepare(sql).bind(...columns.map((column) => row[column] ?? null)));
}

async function runInsertBatch(db: D1Database, table: string, statements: D1PreparedStatement[]): Promise<void> {
  if (!statements.length) return;
  try {
    await db.batch(statements);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Restore insert failed for ${table}: ${message}`);
  }
}

function buildAttachmentBlobLookup(manifest: BackupPayload['manifest']): Map<string, BackupManifestAttachmentBlob> {
  const lookup = new Map<string, BackupManifestAttachmentBlob>();
  for (const item of manifest.attachmentBlobs || []) {
    const cipherId = String(item.cipherId || '').trim();
    const attachmentId = String(item.attachmentId || '').trim();
    const blobName = String(item.blobName || '').trim();
    if (!cipherId || !attachmentId || !isSafeBackupAttachmentBlobName(blobName)) continue;
    lookup.set(`${cipherId}/${attachmentId}`, {
      ...item,
      cipherId,
      attachmentId,
      blobName,
    });
  }
  return lookup;
}

function prepareRemoteAttachmentPayload(
  env: Env,
  payload: BackupPayload,
  files: Record<string, Uint8Array>
): PreparedBackupImportPayload {
  const manifestLookup = buildAttachmentBlobLookup(payload.manifest);
  const storageKind = getBlobStorageKind(env);
  const nextAttachments: SqlRow[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];

  for (const row of payload.db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    const lookupKey = `${cipherId}/${attachmentId}`;
    const ref = manifestLookup.get(lookupKey);
    const sizeBytes = ref?.sizeBytes || Number(row.size || 0) || 0;
    const path = ref ? `attachments/${ref.blobName}` : `attachments/${lookupKey}`;
    const inlinePath = `attachments/${cipherId}/${attachmentId}.bin`;

    if (files[inlinePath]) {
      nextAttachments.push(row);
      continue;
    }
    if (!ref) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    if (storageKind === 'kv' && sizeBytes > KV_MAX_OBJECT_BYTES) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    if (storageKind === null) {
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    nextAttachments.push(row);
  }

  const result = {
    payload: {
      ...payload,
      db: {
        ...payload.db,
        attachments: nextAttachments,
      },
    },
    skipped: {
      reason: skippedItems.length ? 'Some remote attachments were unavailable and were skipped' : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
  return result;
}

async function removeSkippedShadowRows(db: D1Database, attachmentRows: SqlRow[]): Promise<void> {
  if (!attachmentRows.length) return;
  const tableName = shadowTableName('attachments');
  const statements = attachmentRows
    .map((row) => {
      const attachmentId = String(row.id || '').trim();
      const cipherId = String(row.cipher_id || '').trim();
      if (!attachmentId || !cipherId) return null;
      return db.prepare(`DELETE FROM ${tableName} WHERE id = ? AND cipher_id = ?`).bind(attachmentId, cipherId);
    })
    .filter((statement): statement is D1PreparedStatement => !!statement);
  if (!statements.length) return;
  await db.batch(statements);
}

class AttachmentConflictError extends Error {}

// Attachment uploads are immutable. The object store cannot participate in
// the D1 transaction, so never overwrite an existing file while staging a restore.
async function reuseExistingAttachment(env: Env, key: string, bytes: Uint8Array): Promise<boolean> {
  const existing = await getBlobObject(env, key);
  if (!existing) return false;
  const reader = existing.body?.getReader();
  if (reader) {
    let offset = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        if (offset === bytes.length) return true;
        break;
      }
      const chunk: Uint8Array = value;
      if (!chunk.every((byte, index) => byte === bytes[offset + index])) {
        await reader.cancel();
        break;
      }
      offset += chunk.length;
    }
  }
  throw new AttachmentConflictError('Existing attachment differs from backup. Restore to an empty instance to preserve both files.');
}

async function stageBackupFile(env: Env, key: string, bytes: Uint8Array, writtenKeys: Set<string>): Promise<void> {
  if (await reuseExistingAttachment(env, key, bytes)) return;
  await putBlobObject(env, key, bytes, { size: bytes.byteLength, contentType: 'application/octet-stream' });
  writtenKeys.add(key);
}

async function restoreAttachmentFiles(
  env: Env,
  payload: BackupPayload,
  files: Record<string, Uint8Array>,
  writtenKeys: Set<string>,
  token: string,
  replaceExisting: boolean,
  remote?: RemoteAttachmentSource
): Promise<AttachmentRestoreResult> {
  const manifestLookup = remote ? buildAttachmentBlobLookup(payload.manifest) : null;
  const skippedRows: SqlRow[] = [];
  const skippedItems: BackupImportSkipSummary['items'] = [];

  let renewedAt = 0;
  for (const row of payload.db.attachments) {
    const key = attachmentRowKey(row);
    const inlinePath = `attachments/${key}.bin`;
    const ref = manifestLookup?.get(key);
    const path = ref ? `attachments/${ref.blobName}` : inlinePath;
    const bytes = files[inlinePath] || (ref && remote ? await remote.loadAttachment(ref.blobName) : null);
    if (Date.now() - renewedAt >= 60_000) {
      await renewRestore(env.DB, token).run();
      renewedAt = Date.now();
    }
    const sizeBytes = Number(row.size);
    if (!bytes || bytes.byteLength !== sizeBytes) {
      if (replaceExisting) throw new Error('Backup replacement aborted because an attachment is missing or incomplete');
      skippedRows.push(row);
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
      continue;
    }
    try {
      await stageBackupFile(env, key, bytes, writtenKeys);
    } catch (error) {
      if (replaceExisting) {
        if (error instanceof AttachmentConflictError) throw error;
        throw new Error('Backup replacement aborted because an attachment could not be restored', { cause: error });
      }
      skippedRows.push(row);
      skippedItems.push({ kind: 'attachment', path, sizeBytes });
    }
  }

  // A Send pointing at a missing file would create a broken public share.
  // Never commit the metadata unless its immutable object is available.
  for (const file of payload.manifest.sendFileBlobs || []) {
    const kind = getBlobStorageKind(env);
    if (!kind || (kind === 'kv' && file.sizeBytes > KV_MAX_OBJECT_BYTES)) {
      throw new Error('Send file cannot be restored to the configured storage');
    }
    const bytes = files[`${file.blobName}.bin`] ?? await remote?.loadAttachment(file.blobName);
    if (!bytes || bytes.byteLength !== file.sizeBytes) {
      throw new Error('Backup restore aborted because a Send file is missing or incomplete');
    }
    if (Date.now() - renewedAt >= 60_000) {
      await renewRestore(env.DB, token).run();
      renewedAt = Date.now();
    }
    await stageBackupFile(env, file.blobName, bytes, writtenKeys);
  }

  return {
    imported: payload.db.attachments.length - skippedRows.length,
    skippedRows,
    skipped: {
      reason: skippedItems.length ? ATTACHMENT_RESTORE_FAILED_REASON : null,
      attachments: skippedItems.length,
      items: skippedItems,
    },
  };
}

async function cleanupOrphanedBlobFiles(env: Env, beforeKeys: Set<string>, afterKeys: Set<string>): Promise<void> {
  const staleKeys = Array.from(beforeKeys).filter((key) => !afterKeys.has(key));
  for (const key of staleKeys) {
    await deleteBlobObject(env, key);
  }
}

async function importBackupRows(db: D1Database, payload: BackupPayload['db']): Promise<void> {
  const tableName = shadowTableName;
  await runInsertBatch(
    db,
    tableName('config'),
    buildInsertStatements(db, tableName('config'), ['key', 'value'], payload.config || [], true)
  );
  await runInsertBatch(
    db,
    tableName('users'),
    buildInsertStatements(
      db,
      tableName('users'),
      ['id', 'email', 'name', 'master_password_hint', 'master_password_hash', 'key', 'private_key', 'public_key', 'kdf_type', 'kdf_iterations', 'kdf_memory', 'kdf_parallelism', 'security_stamp', 'role', 'status', 'verify_devices', 'totp_secret', 'totp_recovery_code', 'yubikey_key1', 'yubikey_key2', 'yubikey_key3', 'yubikey_key4', 'yubikey_key5', 'yubikey_nfc', 'created_at', 'updated_at'],
      payload.users || []
    )
  );
  await runInsertBatch(
    db,
    tableName('user_revisions'),
    buildInsertStatements(db, tableName('user_revisions'), ['user_id', 'revision_date'], payload.user_revisions || [], true)
  );
  await runInsertBatch(
    db,
    tableName('domain_settings'),
    buildInsertStatements(
      db,
      tableName('domain_settings'),
      ['user_id', 'equivalent_domains', 'custom_equivalent_domains', 'excluded_global_equivalent_domains', 'updated_at'],
      payload.domain_settings || [],
      true
    )
  );
  await runInsertBatch(
    db,
    tableName('webauthn_credentials'),
    buildInsertStatements(
      db,
      tableName('webauthn_credentials'),
      ['id', 'user_id', 'purpose', 'name', 'public_key', 'credential_id', 'counter', 'type', 'aa_guid', 'transports', 'encrypted_user_key', 'encrypted_public_key', 'encrypted_private_key', 'supports_prf', 'created_at', 'updated_at'],
      payload.webauthn_credentials || []
    )
  );
  await runInsertBatch(
    db,
    tableName('folders'),
    buildInsertStatements(db, tableName('folders'), ['id', 'user_id', 'name', 'created_at', 'updated_at'], payload.folders || [])
  );
  await runInsertBatch(
    db,
    tableName('ciphers'),
    buildInsertStatements(
      db,
      tableName('ciphers'),
      ['id', 'user_id', 'type', 'folder_id', 'name', 'notes', 'favorite', 'data', 'reprompt', 'key', 'created_at', 'updated_at', 'archived_at', 'deleted_at'],
      payload.ciphers || []
    )
  );
  await runInsertBatch(
    db,
    tableName('sends'),
    buildInsertStatements(db, tableName('sends'), BACKUP_SEND_COLUMNS, payload.sends || [])
  );
  await runInsertBatch(
    db,
    tableName('attachments'),
    buildInsertStatements(db, tableName('attachments'), ['id', 'cipher_id', 'file_name', 'size', 'size_name', 'key'], payload.attachments || [])
  );
}

export async function importBackupArchiveBytes(
  archiveBytes: Uint8Array,
  env: Env,
  actorUserId: string,
  replaceExisting: boolean,
  progress?: BackupRestoreProgressReporter,
  fileName: string = 'nodewarden_backup.zip'
): Promise<BackupImportExecutionResult> {
  const parsed = parseBackupArchive(archiveBytes);
  validateBackupPayloadContents(parsed.payload, parsed.files);
  const prepared = prepareImportPayloadForTarget(env, parsed.payload, parsed.files);

  return restorePreparedBackup(env, actorUserId, replaceExisting, prepared, parsed.files, fileName, progress);
}

export async function importRemoteBackupArchiveBytes(
  archiveBytes: Uint8Array,
  env: Env,
  actorUserId: string,
  replaceExisting: boolean,
  source: RemoteAttachmentSource,
  progress?: BackupRestoreProgressReporter,
  fileName: string = 'nodewarden_backup.zip'
): Promise<BackupImportExecutionResult> {
  const parsed = parseBackupArchive(archiveBytes, { allowExternalAttachmentBlobs: true });
  const prepared = prepareRemoteAttachmentPayload(env, parsed.payload, parsed.files);
  validateBackupPayloadContents(prepared.payload, parsed.files, { allowExternalAttachmentBlobs: true });

  return restorePreparedBackup(env, actorUserId, replaceExisting, prepared, parsed.files, fileName, progress, source);
}

async function restorePreparedBackup(
  env: Env,
  actorUserId: string,
  replaceExisting: boolean,
  prepared: PreparedBackupImportPayload,
  files: Record<string, Uint8Array>,
  fileName: string,
  progress?: BackupRestoreProgressReporter,
  remote?: RemoteAttachmentSource
): Promise<BackupImportExecutionResult> {
  const source = remote ? 'remote' : 'local';
  if (!replaceExisting) await ensureImportTargetIsFresh(env.DB);
  if (replaceExisting && prepared.skipped.attachments) {
    throw new Error(`Backup replacement aborted because some attachments cannot be restored: ${prepared.skipped.reason}`);
  }

  const token = await acquireRestore(env.DB, replaceExisting);
  const writtenKeys = new Set<string>();
  try {
    const previousBlobKeys = replaceExisting ? await collectCurrentBlobKeys(env.DB) : new Set<string>();
    await progress?.({
      source,
      step: `${source}_create_shadow`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_shadow_title`,
      stageDetail: `txt_backup_restore_progress_${source}_shadow_detail`,
      replaceExisting,
    });
    await createShadowTables(env.DB);
    await progress?.({
      source,
      step: `${source}_import_data`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_data_title`,
      stageDetail: `txt_backup_restore_progress_${source}_data_detail`,
      replaceExisting,
    });
    const db = await importPreparedBackupRows(env.DB, prepared.payload.db, env);
    const preservedSends = replaceExisting ? await stageExcludedSends(env.DB, prepared.payload) : 0;
    const counts = {
      config: (db.config || []).length,
      users: (db.users || []).length,
      domain_settings: (db.domain_settings || []).length,
      user_revisions: (db.user_revisions || []).length,
      webauthn_credentials: (db.webauthn_credentials || []).length,
      folders: (db.folders || []).length,
      ciphers: (db.ciphers || []).length,
      attachments: (db.attachments || []).length,
      sends: (db.sends || []).length + preservedSends,
    };
    await validateShadowTableCounts(env.DB, counts);

    await progress?.({
      source,
      step: `${source}_restore_files`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_files_title`,
      stageDetail: `txt_backup_restore_progress_${source}_files_detail`,
      replaceExisting,
    });
    const restored = await restoreAttachmentFiles(env, prepared.payload, files, writtenKeys, token, replaceExisting, remote);
    if (restored.skippedRows.length) {
      await removeSkippedShadowRows(env.DB, restored.skippedRows);
      await validateShadowTableCounts(env.DB, { ...counts, attachments: restored.imported });
    }
    await progress?.({
      source,
      step: `${source}_finalize`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_finalize_title`,
      stageDetail: `txt_backup_restore_progress_${source}_finalize_detail`,
      replaceExisting,
    });
    await swapShadowTablesIntoPlace(env.DB, replaceExisting, token);
    writtenKeys.clear();
    if (replaceExisting && previousBlobKeys.size) {
      const nextBlobKeys = await collectCurrentBlobKeys(env.DB).catch(() => null);
      if (nextBlobKeys) {
        await cleanupOrphanedBlobFiles(env, previousBlobKeys, nextBlobKeys).catch(() => undefined);
      }
    }

    await progress?.({
      source,
      step: `${source}_complete`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_finalize_title`,
      stageDetail: `txt_backup_restore_progress_${source}_finalize_detail`,
      replaceExisting,
      done: true,
      ok: true,
    });
    return {
      auditActorUserId: (db.users || []).some((row) => String(row.id || '').trim() === actorUserId) ? actorUserId : null,
      result: {
        object: 'instance-backup-import',
        imported: {
          config: (db.config || []).length,
          users: (db.users || []).length,
          domainSettings: (db.domain_settings || []).length,
          userRevisions: (db.user_revisions || []).length,
          webauthnCredentials: (db.webauthn_credentials || []).length,
          folders: (db.folders || []).length,
          ciphers: (db.ciphers || []).length,
          attachments: restored.imported,
          attachmentFiles: restored.imported,
          sends: counts.sends - preservedSends,
          sendFiles: prepared.payload.manifest.sendFileBlobs?.length ?? 0,
        },
        skipped: {
          reason: restored.skipped.reason || prepared.skipped.reason,
          attachments: prepared.skipped.attachments + restored.skipped.attachments,
          items: [...prepared.skipped.items, ...restored.skipped.items],
        },
      },
    };
  } catch (error) {
    // A failed response can still mean the database committed. Re-read live
    // references before removing any newly uploaded, unreferenced files.
    if (writtenKeys.size) {
      const liveKeys = await renewRestore(env.DB, token).run()
        .then(() => collectCurrentBlobKeys(env.DB)).catch(() => null);
      if (liveKeys) await cleanupOrphanedBlobFiles(env, writtenKeys, liveKeys).catch(() => undefined);
    }
    await progress?.({
      source,
      step: `${source}_failed`,
      fileName,
      stageTitle: `txt_backup_restore_progress_${source}_finalize_title`,
      stageDetail: `txt_backup_restore_progress_${source}_finalize_detail`,
      replaceExisting,
      done: true,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  } finally {
    await releaseRestore(env.DB, token).catch(() => undefined);
  }
}
