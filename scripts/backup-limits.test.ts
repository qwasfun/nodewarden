import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { unzipSync, zipSync } from 'fflate';
import { createTestDatabase } from './test-d1';
import type { Env } from '../src/types';
import { handleAdminExportBackup } from '../src/handlers/backup';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { buildBackupArchive, parseBackupArchive, verifyBackupArchiveFileNameChecksum } from '../src/services/backup-archive';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildCompleteAdminBackupExport } from '../webapp/src/lib/api/backup';

const MiB = 1024 * 1024;
const attachmentKey = 'cipher/attachment';
const sendKey = 'sends/send/file';

async function fixture(ctx: TestContext, attachmentSize: number, sendSize?: number) {
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  const now = '2026-01-01T00:00:00.000Z';
  sqlite.prepare(`INSERT INTO users(id, email, master_password_hash, key, kdf_type, kdf_iterations,
    security_stamp, role, created_at, updated_at) VALUES ('owner', 'test@example.test', 'test',
    'key', 0, 600000, 'stamp', 'admin', ?, ?)`).run(now, now);
  sqlite.prepare(`INSERT INTO ciphers(id, user_id, type, data, created_at, updated_at)
    VALUES ('cipher','owner',1,'{}',?,?)`).run(now, now);
  sqlite.prepare(`INSERT INTO attachments(id, cipher_id, file_name, size, size_name)
    VALUES ('attachment','cipher','name',?, 'size')`).run(attachmentSize);
  if (sendSize !== undefined) {
    sqlite.prepare(`INSERT INTO sends(id, user_id, type, name, data, key, created_at, updated_at, deletion_date)
      VALUES ('send','owner',1,'name',?,'key',?,?,'2099-01-01T00:00:00.000Z')`)
      .run(JSON.stringify({ id: 'file', size: sendSize, fileName: 'file' }), now, now);
  }
  const env = {
    DB,
    NOTIFICATIONS_HUB: {
      idFromName: (id: string) => id,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, env };
}

function localClient(archive: { bytes: Uint8Array; fileName: string }, files: Record<string, number> = {}) {
  const requests: string[] = [];
  const steps: string[] = [];
  const run = (includeAttachments = true) => buildCompleteAdminBackupExport(async (url, init) => {
    if (url === '/api/admin/backup/export') {
      return new Response(archive.bytes, {
        headers: { 'Content-Disposition': `attachment; filename="${archive.fileName}"` },
      });
    }
    assert.equal(url, '/api/admin/backup/blob');
    const { blobName } = JSON.parse(String(init?.body));
    requests.push(blobName);
    if (!(blobName in files)) throw new Error('Unexpected blob download');
    return new Response(new Uint8Array(files[blobName]).fill(9));
  }, 'fixture', includeAttachments, async (event) => { steps.push(event.step); });
  return { run, requests, steps };
}

async function exportEndpoint(env: Env) {
  const admin = (await new StorageService(env.DB).getUserById('owner'))!;
  admin.masterPasswordHash = await new AuthService(env).hashPasswordServer('fixture');
  return (init: RequestInit) =>
    handleAdminExportBackup(new Request('https://vault.example.test/api/admin/backup/export', init), env, admin);
}

test('a 64 MiB attachment cannot produce a local ZIP but remains eligible for remote storage', async (ctx) => {
  const { env } = await fixture(ctx, 64 * MiB);
  await assert.rejects(buildBackupArchive(env, new Date(), { localExport: true }), /64 MiB/i);
  const remote = await buildBackupArchive(env);
  const { payload } = parseBackupArchive(remote.bytes, { allowExternalAttachmentBlobs: true });
  assert.equal(payload.manifest.attachmentBlobs?.[0].sizeBytes, 64 * MiB);
  const client = localClient(remote);
  await assert.rejects(client.run(), /64 MiB/i);
  assert.deepEqual(client.requests, []);
  assert.ok(!client.steps.includes('export_client_save'));
});

test('the local export endpoint rejects an oversized request with actionable feedback before logging success', async (ctx) => {
  const { env, sqlite } = await fixture(ctx, 64 * MiB);
  const requestExport = await exportEndpoint(env);
  await assert.rejects(buildCompleteAdminBackupExport(async (path, init) => {
    assert.equal(path, '/api/admin/backup/export');
    const response = await requestExport(init!);
    assert.equal(response.status, 413);
    return response;
  }, 'fixture', true), /64 MiB.*remote backup/i);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE action='admin.backup.export'").get()?.n, 0);
});

test('cached Web Vault clients must update only when they need to package Send files', async (ctx) => {
  const { env, sqlite } = await fixture(ctx, 3, 5);
  const requestExport = await exportEndpoint(env);
  const legacy = (includeAttachments: boolean) => requestExport({
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: 'fixture', includeAttachments }),
  });
  const unsupported = await legacy(true);
  assert.equal(unsupported.status, 409);
  assert.match(await unsupported.text(), /update.*Web Vault/i);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE action='admin.backup.export'").get()?.n, 0);

  const result = await buildCompleteAdminBackupExport(async (url, init) => {
    if (url === '/api/admin/backup/export') return requestExport(init!);
    assert.equal(url, '/api/admin/backup/blob');
    return new Response(new Uint8Array(JSON.parse(String(init?.body)).blobName === sendKey ? 5 : 3));
  }, 'fixture', true);
  assert.equal(parseBackupArchive(result.bytes).files[`${sendKey}.bin`].byteLength, 5);

  assert.equal((await legacy(false)).status, 200);
  sqlite.exec("UPDATE sends SET type=0, data='{}'");
  assert.equal((await legacy(true)).status, 200);
  sqlite.exec("DELETE FROM sends");
  assert.equal((await legacy(true)).status, 200);
});

test('database JSON over 32 MiB fails before ZIP packaging even without attachments', async (ctx) => {
  const { env, sqlite } = await fixture(ctx, 3);
  // Each control character serializes to six UTF-8 bytes in the JSON export.
  sqlite.prepare("INSERT INTO config(key, value) VALUES ('large', ?)").run('\u0001'.repeat(Math.ceil(32 * MiB / 6)));
  const steps: string[] = [];
  await assert.rejects(buildBackupArchive(env, new Date(), {
    includeAttachments: false, progress: async ({ step }) => { steps.push(step); },
  }), /database payload.*32 MiB/i);
  assert.deepEqual(steps, ['collect_data']);
});

test('local preflight counts the actual ZIP headers and accepts the exact size boundary', async (ctx) => {
  const { env, sqlite } = await fixture(ctx, 64 * MiB);
  const initial = await buildBackupArchive(env);
  const entries = unzipSync(initial.bytes);
  entries[`attachments/${attachmentKey}.bin`] = new Uint8Array(0);
  const available = 64 * MiB - zipSync(entries, { level: 0 }).byteLength;
  const update = sqlite.prepare('UPDATE attachments SET size = ?');
  update.run(available);
  await buildBackupArchive(env, new Date(), { localExport: true });
  update.run(available + 1);
  await assert.rejects(buildBackupArchive(env, new Date(), { localExport: true }), /64 MiB/i);
});

test('attachment and Send files share the byte and entry budgets of the local ZIP', async (ctx) => {
  const { env, sqlite } = await fixture(ctx, 32 * MiB, 32 * MiB);
  await assert.rejects(buildBackupArchive(env, new Date(), { localExport: true }), /64 MiB/i);
  sqlite.prepare('UPDATE attachments SET size = 1').run();
  sqlite.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<9996)
    INSERT INTO attachments(id,cipher_id,file_name,size,size_name) SELECT 'f'||i,'cipher','name',1,'1 B' FROM n`);
  // 9,997 attachments, one Send file and two JSON files.
  await buildBackupArchive(env, new Date(), { localExport: true });
  sqlite.prepare("INSERT INTO attachments VALUES ('more','cipher','name',1,'1 B',NULL)").run();
  await assert.rejects(buildBackupArchive(env, new Date(), { localExport: true }), /too many files/i);
  const client = localClient(await buildBackupArchive(env));
  await assert.rejects(client.run(), /too many files/i);
  assert.deepEqual(client.requests, []);
});

test('local ZIP includes both attachment and Send files and retains a valid checksum', async (ctx) => {
  const { env } = await fixture(ctx, 3, 5);
  const client = localClient(await buildBackupArchive(env, new Date(), { localExport: true }), {
    [attachmentKey]: 3, [sendKey]: 5,
  });
  const result = await client.run();
  assert.deepEqual(client.requests.sort(), [attachmentKey, sendKey]);
  assert.equal(client.steps.at(-1), 'export_client_save');
  assert.ok(await verifyBackupArchiveFileNameChecksum(result.bytes, result.fileName));
  const { files } = parseBackupArchive(result.bytes);
  assert.deepEqual(files[`attachments/${attachmentKey}.bin`], new Uint8Array(3).fill(9));
  assert.deepEqual(files[`${sendKey}.bin`], new Uint8Array(5).fill(9));
});

test('incomplete blob downloads fail before the browser saves an unusable ZIP', async (ctx) => {
  const { env } = await fixture(ctx, 3);
  const client = localClient(await buildBackupArchive(env), { [attachmentKey]: 2 });
  await assert.rejects(client.run(), /size does not match/i);
  assert.deepEqual(client.requests, [attachmentKey]);
  assert.ok(!client.steps.includes('export_client_save'));
});

test('a metadata-only export still returns the original ZIP without fetching blobs', async (ctx) => {
  const { env } = await fixture(ctx, 80 * MiB);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false, localExport: true });
  const client = localClient(archive);
  const result = await client.run(false);
  assert.deepEqual(client.requests, []);
  assert.deepEqual(result.bytes, archive.bytes);
  assert.equal(parseBackupArchive(result.bytes).payload.db.attachments.length, 0);
});
