import { base64ToBytes, decryptBw, decryptBwFileData, decryptStr, encryptBw, encryptBwFileData, sha256Base64 } from '../crypto';
import type {
  Cipher,
  CipherPasswordHistoryEntry,
  Folder,
  SessionState,
  VaultDraft,
  VaultDraftField,
} from '../types';
import {
  BULK_API_CHUNK_SIZE,
  chunkArray,
  createApiError,
  parseErrorMessage,
  parseJson,
  uploadDirectEncryptedPayload,
  uploadWithProgress,
  type AuthedFetch,
} from './shared';
import { readResponseBytesWithProgress } from '../download';
import { loadVaultCoreSyncSnapshot } from './vault-sync';
import { cipherFieldMetadata } from '../cipher-fields';
import { t } from '../i18n';

type CipherLoginData = NonNullable<Cipher['login']>;
const NODEWARDEN_WEB_REPAIR_HEADER = 'X-NodeWarden-Web';

export async function getFolders(authedFetch: AuthedFetch, cacheKey: string): Promise<Folder[]> {
  const body = await loadVaultCoreSyncSnapshot(authedFetch, cacheKey);
  return body.folders || [];
}

export async function getFolderById(authedFetch: AuthedFetch, folderId: string): Promise<Folder> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`);
  if (resp.status === 404) throw createApiError('Folder not found', 404);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Load folder failed'));
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Load folder failed');
  return body;
}

export async function createFolder(
  authedFetch: AuthedFetch,
  session: SessionState,
  name: string
): Promise<Folder> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  const encryptedName = await encryptBw(new TextEncoder().encode(name), enc, mac);
  const resp = await authedFetch('/api/folders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: encryptedName }),
  });
  if (!resp.ok) throw new Error('Create folder failed');
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Create folder failed');
  return body;
}

export async function encryptFolderImportName(session: SessionState, name: string): Promise<string> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  return encryptBw(new TextEncoder().encode(name), enc, mac);
}

export async function deleteFolder(authedFetch: AuthedFetch, folderId: string): Promise<void> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  if (!resp.ok) throw new Error('Delete folder failed');
}

export async function bulkDeleteFolders(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/folders/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk delete folders failed');
  }
}

export async function updateFolder(
  authedFetch: AuthedFetch,
  session: SessionState,
  folderId: string,
  name: string
): Promise<Folder> {
  const id = String(folderId || '').trim();
  if (!id) throw new Error('Folder id is required');
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const enc = base64ToBytes(session.symEncKey);
  const mac = base64ToBytes(session.symMacKey);
  const encryptedName = await encryptBw(new TextEncoder().encode(name), enc, mac);
  const resp = await authedFetch(`/api/folders/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: encryptedName }),
  });
  if (!resp.ok) throw new Error('Update folder failed');
  const body = await parseJson<Folder>(resp);
  if (!body?.id) throw new Error('Update folder failed');
  return body;
}

export async function getCiphers(authedFetch: AuthedFetch, cacheKey: string): Promise<Cipher[]> {
  const body = await loadVaultCoreSyncSnapshot(authedFetch, cacheKey);
  return body.ciphers || [];
}

export async function getCipherById(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}`);
  if (resp.status === 404) throw createApiError('Cipher not found', 404);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Load cipher failed'));
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw new Error('Load cipher failed');
  return body;
}

export interface CiphersImportPayload {
  ciphers: Array<Record<string, unknown>>;
  folders: Array<{ name: string }>;
  folderRelationships: Array<{ key: number; value: number }>;
}

export interface ImportedCipherMapEntry {
  index: number;
  sourceId: string | null;
  id: string;
}

export function parseImportCipherIndex(raw: unknown): number | null {
  // Preserve decimal strings without coercing null, empty text or false to item zero.
  const index = typeof raw === 'string' && /^\d+$/.test(raw.trim()) ? Number(raw) : raw;
  return typeof index === 'number' && Number.isSafeInteger(index) && index >= 0 ? index : null;
}

const IMPORT_ITEM_LIMIT = 5000;

export async function importCiphers(
  authedFetch: AuthedFetch,
  payload: CiphersImportPayload,
  options?: { returnCipherMap?: boolean }
): Promise<ImportedCipherMapEntry[] | null> {
  const returnCipherMap = !!options?.returnCipherMap;
  const url = returnCipherMap ? '/api/ciphers/import?returnCipherMap=1' : '/api/ciphers/import';
  const totalItems = (payload.folders?.length || 0) + (payload.ciphers?.length || 0);
  if (totalItems > IMPORT_ITEM_LIMIT) {
    throw new Error(`Import exceeds maximum of ${IMPORT_ITEM_LIMIT} items`);
  }
  const resp = await authedFetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Import failed'));
  if (!returnCipherMap) return null;

  const body =
    (await parseJson<{
      cipherMap?: Array<{ index?: number; sourceId?: string | null; id?: string }>;
    }>(resp)) || {};
  if (!Array.isArray(body.cipherMap)) return [];

  const responses: ImportedCipherMapEntry[] = [];
  for (const row of body.cipherMap) {
    const index = parseImportCipherIndex(row?.index);
    const id = String(row?.id || '').trim();
    if (index === null || index >= payload.ciphers.length || !id) continue;
    const sourceRaw = String(row?.sourceId || '').trim();
    responses.push({
      index,
      id,
      sourceId: sourceRaw || null,
    });
  }
  return responses;
}

export interface AttachmentDownloadInfo {
  id: string;
  url: string;
  fileName: string | null;
  key: string | null;
  size: string | null;
  sizeName: string | null;
}

export async function getAttachmentDownloadInfo(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string
): Promise<AttachmentDownloadInfo> {
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`);
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to load attachment'));
  const body =
    (await parseJson<{
      id?: string;
      url?: string;
      fileName?: string | null;
      key?: string | null;
      size?: string | null;
      sizeName?: string | null;
    }>(resp)) || {};
  const id = String(body.id || attachmentId || '').trim();
  const url = String(body.url || '').trim();
  if (!id || !url) throw new Error('Invalid attachment download response');
  return {
    id,
    url,
    fileName: body.fileName ?? null,
    key: body.key ?? null,
    size: body.size ?? null,
    sizeName: body.sizeName ?? null,
  };
}

function looksLikeCipherString(value: unknown): boolean {
  return /^\d+\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+(?:\|[A-Za-z0-9+/=]+)?$/.test(String(value || '').trim());
}

// A lost response can leave metadata alone or a completely committed attachment.
async function resumeCipherAttachment(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipherId: string,
  attachmentId: string,
  wrappedKey: string,
  itemKeys: { enc: Uint8Array; mac: Uint8Array },
  file: File,
  onProgress?: (percent: number | null) => void
): Promise<void> {
  const info = await getAttachmentDownloadInfo(authedFetch, cipherId, attachmentId);
  if (info.key !== wrappedKey || info.id !== attachmentId) throw new Error(t('txt_item_changed_elsewhere'));
  const key = await decryptBw(wrappedKey, itemKeys.enc, itemKeys.mac);
  const stored = await fetch(info.url, { cache: 'no-store' });
  if (!stored.ok && stored.status !== 404) throw new Error(t('txt_upload_attachment_failed'));
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (stored.ok) {
    const plain = await decryptBwFileData(new Uint8Array(await stored.arrayBuffer()), key.slice(0, 32), key.slice(32, 64));
    if (!sameBytes(plain, bytes)) throw new Error(t('txt_item_changed_elsewhere'));
    return;
  }
  const encrypted = await encryptBwFileData(bytes, key.slice(0, 32), key.slice(32, 64));
  await putAttachmentBlob(session, cipherId, attachmentId, encrypted, t('txt_upload_attachment_failed'), onProgress);
}

export async function uploadCipherAttachment(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipherId: string,
  file: File,
  cipherForKey?: Cipher | null,
  onProgress?: (percent: number | null) => void,
  attempt?: { wrappedKey?: string }
): Promise<void> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  if (!file) throw new Error('File is required');

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const itemKeys = await getCipherKeys(cipherForKey || null, userEnc, userMac);

  // Match the unique encrypted key generated for this upload, never just the name or size.
  if (attempt?.wrappedKey) {
    const matches = (cipherForKey?.attachments ?? []).filter((attachment) => attachment.key === attempt.wrappedKey);
    if (matches.length > 1) throw new Error(t('txt_item_changed_elsewhere'));
    if (matches.length) {
      if (!matches[0].id) throw new Error(t('txt_upload_attachment_failed'));
      return resumeCipherAttachment(authedFetch, session, id, matches[0].id, attempt.wrappedKey, itemKeys, file, onProgress);
    }
  }

  const encryptedFileName = await encryptTextValue(file.name, itemKeys.enc, itemKeys.mac);
  if (!encryptedFileName) throw new Error('Invalid attachment name');

  const attachmentRawKey = crypto.getRandomValues(new Uint8Array(64));
  const attachmentWrappedKey = await encryptBw(attachmentRawKey, itemKeys.enc, itemKeys.mac);
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const encryptedBytes = await encryptBwFileData(fileBytes, attachmentRawKey.slice(0, 32), attachmentRawKey.slice(32, 64));

  if (attempt) attempt.wrappedKey = attachmentWrappedKey;
  const metaResp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/attachment/v2`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fileName: encryptedFileName,
      key: attachmentWrappedKey,
      fileSize: encryptedBytes.byteLength,
    }),
  });
  if (!metaResp.ok) throw new Error(await parseErrorMessage(metaResp, 'Create attachment failed'));

  const meta =
    (await parseJson<{
      attachmentId?: string;
      url?: string;
      fileUploadType?: number;
    }>(metaResp)) || {};
  const attachmentId = String(meta.attachmentId || '').trim();
  const uploadUrl = String(meta.url || '').trim();
  if (!attachmentId || !uploadUrl) throw new Error('Create attachment failed');
  if (!session.accessToken) throw new Error('Unauthorized');

  const payload = new ArrayBuffer(encryptedBytes.byteLength);
  new Uint8Array(payload).set(encryptedBytes);
  const uploadResp = await uploadDirectEncryptedPayload({
    accessToken: session.accessToken,
    uploadUrl,
    payload,
    fileUploadType: meta.fileUploadType,
    unsupportedMessage: 'Unsupported attachment upload type',
    onProgress,
  });
  if (!uploadResp.ok) {
    // A transient failure may be a lost acknowledgement of a successful write.
    if (!attempt || uploadResp.status === 400 || uploadResp.status === 413) {
      await deleteCipherAttachment(authedFetch, id, attachmentId).catch(() => {});
    }
    throw new Error(await parseErrorMessage(uploadResp, 'Upload attachment failed'));
  }
}

export async function deleteCipherAttachment(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string
): Promise<void> {
  const cid = String(cipherId || '').trim();
  const aid = String(attachmentId || '').trim();
  if (!cid || !aid) throw new Error('Attachment id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cid)}/attachment/${encodeURIComponent(aid)}`, {
    method: 'DELETE',
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Delete attachment failed'));
}

export async function repairCipherAttachmentMetadata(
  authedFetch: AuthedFetch,
  cipherId: string,
  attachmentId: string,
  metadata: { fileName?: string; key?: string | null }
): Promise<void> {
  const resp = await authedFetch(
    `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}/metadata`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(metadata),
    }
  );
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Update attachment metadata failed'));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

async function decryptCipherStringWithKey(
  value: string,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Uint8Array | null> {
  try {
    return await decryptBw(value, enc, mac);
  } catch {
    return null;
  }
}

async function decryptAttachmentFileName(
  rawFileName: string,
  itemKeys: { enc: Uint8Array; mac: Uint8Array },
  userKeys: { enc: Uint8Array; mac: Uint8Array }
): Promise<{ fileName: string; source: 'plain' | 'item' | 'user' }> {
  const fallback = rawFileName || 'attachment.bin';
  if (!rawFileName || !looksLikeCipherString(rawFileName)) return { fileName: fallback, source: 'plain' };

  try {
    const fileName = await decryptStr(rawFileName, itemKeys.enc, itemKeys.mac);
    if (fileName) return { fileName, source: 'item' };
  } catch {
    // 继续尝试旧 user key 文件名。
  }

  if (!sameBytes(itemKeys.enc, userKeys.enc) || !sameBytes(itemKeys.mac, userKeys.mac)) {
    try {
      const fileName = await decryptStr(rawFileName, userKeys.enc, userKeys.mac);
      if (fileName) return { fileName, source: 'user' };
    } catch {
      // 保留原始文件名。
    }
  }

  return { fileName: fallback, source: 'plain' };
}

type AttachmentDecryptMode = 'attachment-item' | 'attachment-user' | 'legacy-item' | 'legacy-user';

interface AttachmentDecryptCandidate {
  mode: AttachmentDecryptMode;
  enc: Uint8Array;
  mac: Uint8Array;
  rawAttachmentKey: Uint8Array | null;
}

async function putAttachmentBlob(
  session: SessionState,
  cipherId: string,
  attachmentId: string,
  encryptedBytes: Uint8Array,
  fallback: string,
  onProgress?: (percent: number | null) => void
): Promise<void> {
  if (!session.accessToken) throw new Error('Unauthorized');
  const payload = new ArrayBuffer(encryptedBytes.byteLength);
  new Uint8Array(payload).set(encryptedBytes);
  const resp = await uploadWithProgress(`/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`, {
    accessToken: session.accessToken,
    method: 'PUT',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: payload,
    onProgress,
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, fallback));
}

export async function downloadCipherAttachmentDecrypted(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipher: Cipher,
  attachmentId: string,
  onProgress?: (percent: number | null) => void
): Promise<{ fileName: string; bytes: Uint8Array }> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const cid = String(cipher?.id || '').trim();
  const aid = String(attachmentId || '').trim();
  if (!cid || !aid) throw new Error('Attachment id is required');

  const info = await getAttachmentDownloadInfo(authedFetch, cid, aid);
  const rawResp = await fetch(info.url, { cache: 'no-store' });
  if (!rawResp.ok) throw new Error('Download attachment failed');
  const encryptedBytes = await readResponseBytesWithProgress(rawResp, (progress) => onProgress?.(progress.percent));

  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const itemKeys = await getCipherKeys(cipher, userEnc, userMac);
  const userKeys = { enc: userEnc, mac: userMac };

  const candidates: AttachmentDecryptCandidate[] = [];
  const keyCipher = String(info.key || '').trim();
  if (keyCipher && looksLikeCipherString(keyCipher)) {
    const itemWrappedKey = await decryptCipherStringWithKey(keyCipher, itemKeys.enc, itemKeys.mac);
    if (itemWrappedKey && itemWrappedKey.length >= 64) {
      candidates.push({
        mode: 'attachment-item',
        enc: itemWrappedKey.slice(0, 32),
        mac: itemWrappedKey.slice(32, 64),
        rawAttachmentKey: itemWrappedKey,
      });
    }

    if (!sameBytes(itemKeys.enc, userEnc) || !sameBytes(itemKeys.mac, userMac)) {
      const userWrappedKey = await decryptCipherStringWithKey(keyCipher, userEnc, userMac);
      if (userWrappedKey && userWrappedKey.length >= 64) {
        candidates.push({
          mode: 'attachment-user',
          enc: userWrappedKey.slice(0, 32),
          mac: userWrappedKey.slice(32, 64),
          rawAttachmentKey: userWrappedKey,
        });
      }
    }
  }
  candidates.push({ mode: 'legacy-item', enc: itemKeys.enc, mac: itemKeys.mac, rawAttachmentKey: null });
  if (!sameBytes(itemKeys.enc, userEnc) || !sameBytes(itemKeys.mac, userMac)) {
    candidates.push({ mode: 'legacy-user', enc: userEnc, mac: userMac, rawAttachmentKey: null });
  }

  let plainBytes: Uint8Array | null = null;
  let usedCandidate: AttachmentDecryptCandidate | null = null;
  for (const candidate of candidates) {
    try {
      plainBytes = await decryptBwFileData(encryptedBytes, candidate.enc, candidate.mac);
      usedCandidate = candidate;
      break;
    } catch {
      // 继续尝试下一种旧附件格式。
    }
  }
  if (!plainBytes || !usedCandidate) throw new Error('Attachment decryption failed');

  const fileNameRaw = String(info.fileName || '').trim();
  const nameResult = await decryptAttachmentFileName(fileNameRaw, itemKeys, userKeys);
  const fileName = nameResult.fileName || `attachment-${aid}`;

  try {
    const metadata: { fileName?: string; key?: string | null } = {};
    if (nameResult.source === 'user') {
      metadata.fileName = await encryptTextValue(fileName, itemKeys.enc, itemKeys.mac) || undefined;
    }

    if (usedCandidate.mode === 'attachment-user' && usedCandidate.rawAttachmentKey) {
      metadata.key = await encryptBw(usedCandidate.rawAttachmentKey, itemKeys.enc, itemKeys.mac);
    } else if (usedCandidate.mode === 'legacy-item') {
      metadata.key = null;
    } else if (usedCandidate.mode === 'legacy-user') {
      const repairedBytes = await encryptBwFileData(plainBytes, itemKeys.enc, itemKeys.mac);
      await putAttachmentBlob(session, cid, aid, repairedBytes, 'Repair attachment upload failed');
      metadata.key = null;
    }

    if (Object.keys(metadata).length > 0) {
      await repairCipherAttachmentMetadata(authedFetch, cid, aid, metadata);
    }
  } catch {
    // 修复失败不影响本次下载，旧附件内容已经成功解密。
  }

  return { fileName, bytes: plainBytes };
}

function asNullable(v: string): string | null {
  const s = String(v || '').trim();
  return s ? s : null;
}

function parseFieldType(v: number | string): 0 | 1 | 2 | 3 {
  if (typeof v === 'number') {
    if (v === 1 || v === 2 || v === 3) return v;
    return 0;
  }
  const s = String(v).trim().toLowerCase();
  if (s === '1' || s === 'hidden') return 1;
  if (s === '2' || s === 'boolean' || s === 'checkbox') return 2;
  if (s === '3' || s === 'linked' || s === 'link') return 3;
  return 0;
}

async function encryptTextValue(value: string, enc: Uint8Array, mac: Uint8Array): Promise<string | null> {
  const s = String(value ?? '');
  if (!s.length) return null;
  return encryptBw(new TextEncoder().encode(s), enc, mac);
}

function stripDecodedObjectFields(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    if (/^dec[A-Z]/.test(key)) continue;
    out[key] = item;
  }
  return out;
}

async function encryptObjectFields(
  existing: unknown,
  entries: Array<[string, string]>,
  draft: VaultDraft,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Record<string, unknown>> {
  const out = stripDecodedObjectFields(existing);
  for (const [fieldName, draftKey] of entries) {
    out[fieldName] = await encryptTextValue(String((draft as unknown as Record<string, unknown>)[draftKey] || ''), enc, mac);
  }
  return out;
}

async function encryptPasswordHistory(
  entries: CipherPasswordHistoryEntry[] | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<CipherPasswordHistoryEntry[] | null> {
  if (!Array.isArray(entries) || entries.length === 0) return null;

  const out: CipherPasswordHistoryEntry[] = [];
  for (const entry of entries) {
    const rawPassword = String(entry?.password || '');
    const hasDecryptedPassword = typeof entry?.decPassword === 'string';
    const plainPassword = entry?.decPassword ?? rawPassword;
    const encryptedPassword = hasDecryptedPassword
      ? await encryptBw(new TextEncoder().encode(plainPassword), enc, mac)
      : looksLikeCipherString(rawPassword)
      ? rawPassword
      : await encryptTextValue(plainPassword, enc, mac);
    if (!encryptedPassword) continue;
    out.push({
      ...stripDecodedObjectFields(entry),
      password: encryptedPassword,
      lastUsedDate: toIsoDateOrNow(entry?.lastUsedDate),
    });
  }

  return out.length ? out : null;
}

async function buildUpdatedPasswordHistory(
  cipher: Cipher | null,
  draft: VaultDraft,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<CipherPasswordHistoryEntry[] | null> {
  const existingHistory = Array.isArray(cipher?.passwordHistory) ? cipher.passwordHistory : [];
  const currentPassword = String(cipher?.login?.decPassword || '');
  const nextPassword = String(draft.loginPassword || '');
  const passwordChanged = currentPassword !== nextPassword;
  const history = await encryptPasswordHistory(existingHistory, enc, mac);

  if (!passwordChanged || !currentPassword.length) {
    return history;
  }

  const encryptedCurrentPassword = await encryptTextValue(currentPassword, enc, mac);
  if (!encryptedCurrentPassword) {
    return history;
  }

  const nextEntries: CipherPasswordHistoryEntry[] = [
    {
      password: encryptedCurrentPassword,
      lastUsedDate: new Date().toISOString(),
    },
    ...(history || []),
  ];
  return nextEntries.slice(0, 5);
}

function hasUnlabelledFieldData(field: VaultDraftField): boolean {
  return !String(field.label || '').trim()
    && (!!field.value || field.linkedId != null || Object.keys(field.extra || {}).length > 0);
}

async function encryptCustomFields(
  fields: VaultDraftField[],
  enc: Uint8Array,
  mac: Uint8Array,
  importing: boolean
): Promise<Array<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  for (const field of fields || []) {
    const label = String(field.label || '').trim();
    const type = parseFieldType(field.type);
    // Linked fields are hidden in the editor, so the user cannot supply a label.
    const linked = type === 3 && field.linkedId != null;
    if (!label && !linked) {
      if (!hasUnlabelledFieldData(field)) continue;
      if (!importing) throw new Error(t('txt_field_label_is_required'));
    }
    out.push({
      ...cipherFieldMetadata(field.extra || {}).extra,
      type,
      name: await encryptBw(new TextEncoder().encode(label), enc, mac),
      value: await encryptTextValue(String(field.value || ''), enc, mac),
      ...(type === 3 ? { linkedId: field.linkedId ?? null } : {}),
    });
  }
  return out;
}

async function encryptUris(
  uris: VaultDraft['loginUris'],
  enc: Uint8Array,
  mac: Uint8Array
): Promise<Array<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  // URI order, path case, match rules and extensions belong to each row.
  for (const entry of uris || []) {
    const original = entry.originalUri === entry.uri;
    const uri = original ? entry.uri : entry.uri.trim();
    if (!uri && !entry.preserveEmpty) continue;
    const preservedExtra =
      entry?.extra && typeof entry.extra === 'object'
        ? { ...entry.extra }
        : {};
    if (!original) {
      delete preservedExtra.uriChecksum;
    }
    const preservedChecksum = typeof preservedExtra.uriChecksum === 'string' && looksLikeCipherString(preservedExtra.uriChecksum)
      ? preservedExtra.uriChecksum
      : null;
    const uriChecksum = preservedChecksum || await encryptTextValue(await sha256Base64(uri), enc, mac);
    out.push({
      ...preservedExtra,
      uri: await encryptBw(new TextEncoder().encode(uri), enc, mac),
      uriChecksum,
      match: typeof entry?.match === 'number' && Number.isFinite(entry.match) ? entry.match : null,
    });
  }
  return out;
}

function toIsoDateOrNow(value: unknown): string {
  const raw = String(value ?? '').trim();
  if (!raw) return new Date().toISOString();
  const parsed = new Date(raw);
  if (!Number.isFinite(parsed.getTime())) return new Date().toISOString();
  return parsed.toISOString();
}

async function normalizeFido2Credentials(
  credentials: Array<Record<string, unknown>> | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array,
  stored: CipherLoginData['fido2Credentials'],
  importing: boolean
): Promise<Array<Record<string, unknown>> | null> {
  if (!Array.isArray(credentials) || credentials.length === 0) return null;
  const encryptValue = (value: unknown, fallback = '') => {
    const text = String(value ?? '') || fallback;
    if (!importing && looksLikeCipherString(text)) return text;
    return encryptBw(new TextEncoder().encode(text), enc, mac);
  };
  const encryptOptional = (value: unknown) => value == null || value === '' ? null : encryptValue(value);
  const out: Array<Record<string, unknown>> = [];
  for (const credential of credentials) {
    if (!credential || typeof credential !== 'object') continue;
    // Web edits only remove passkeys. Preserve retained encrypted records
    // verbatim, including extensions that the current editor cannot display.
    const original = stored?.find((item) => item.credentialId && item.credentialId === credential.credentialId);
    if (original) {
      out.push(stripDecodedObjectFields(original));
      continue;
    }
    out.push({
      credentialId: await encryptValue(credential.credentialId),
      keyType: await encryptValue(credential.keyType, 'public-key'),
      keyAlgorithm: await encryptValue(credential.keyAlgorithm, 'ECDSA'),
      keyCurve: await encryptValue(credential.keyCurve, 'P-256'),
      keyValue: await encryptValue(credential.keyValue),
      rpId: await encryptValue(credential.rpId),
      rpName: await encryptOptional(credential.rpName),
      userHandle: await encryptOptional(credential.userHandle),
      userName: await encryptOptional(credential.userName),
      userDisplayName: await encryptOptional(credential.userDisplayName),
      counter: await encryptValue(credential.counter, '0'),
      discoverable: await encryptValue(credential.discoverable, 'false'),
      creationDate: toIsoDateOrNow(credential.creationDate),
    });
  }
  return out.length ? out : null;
}

async function getCipherKeys(
  cipher: Cipher | null,
  userEnc: Uint8Array,
  userMac: Uint8Array
): Promise<{ enc: Uint8Array; mac: Uint8Array; key: string | null }> {
  if (cipher?.key) {
    try {
      const raw = await decryptBw(cipher.key, userEnc, userMac);
      if (raw.length >= 64) return { enc: raw.slice(0, 32), mac: raw.slice(32, 64), key: cipher.key };
    } catch {
      // use user key
    }
  }
  return { enc: userEnc, mac: userMac, key: null };
}

// Checksum repair must authenticate the URL itself. A decoded display value may
// be stale, and trimming it changes the bytes that other clients will check.
async function repairCipherLoginUris(
  login: CipherLoginData,
  enc: Uint8Array,
  mac: Uint8Array,
  replacements: Map<string, string>
): Promise<CipherLoginData | null> {
  const uris = [...(login.uris || [])];
  let changed = false;
  for (const [index, entry] of uris.entries()) {
    if (!entry.uri?.startsWith('2.')) continue;
    const uri = replacements.get(entry.uri) ?? entry.uri;
    let expected: string;
    try {
      expected = await sha256Base64(await decryptBw(uri, enc, mac));
    } catch {
      continue;
    }
    if (entry.uriChecksum?.startsWith('2.')) {
      try {
        if (await decryptStr(entry.uriChecksum, enc, mac) === expected) continue;
      } catch {
        // A checksum can be rebuilt from the authenticated URL.
      }
    }
    uris[index] = { ...entry, uriChecksum: await encryptTextValue(expected, enc, mac) };
    changed = true;
  }
  return changed ? { ...login, uris } : null;
}

function isResolvedEncryptedField(raw: unknown, decrypted: unknown): boolean {
  const encrypted = String(raw || '').trim();
  if (!looksLikeCipherString(encrypted)) return true;
  return typeof decrypted === 'string' && !looksLikeCipherString(decrypted);
}

function encryptedFieldPairs(cipher: Cipher): Array<[unknown, unknown]> {
  return [
    [cipher.name, cipher.decName],
    [cipher.notes, cipher.decNotes],
    [cipher.login?.username, cipher.login?.decUsername],
    [cipher.login?.password, cipher.login?.decPassword],
    [cipher.login?.totp, cipher.login?.decTotp],
    ...(cipher.login?.uris || []).map((uri) => [uri.uri, uri.decUri] as [unknown, unknown]),
    [cipher.card?.cardholderName, cipher.card?.decCardholderName],
    [cipher.card?.number, cipher.card?.decNumber],
    [cipher.card?.brand, cipher.card?.decBrand],
    [cipher.card?.expMonth, cipher.card?.decExpMonth],
    [cipher.card?.expYear, cipher.card?.decExpYear],
    [cipher.card?.code, cipher.card?.decCode],
    [cipher.identity?.title, cipher.identity?.decTitle],
    [cipher.identity?.firstName, cipher.identity?.decFirstName],
    [cipher.identity?.middleName, cipher.identity?.decMiddleName],
    [cipher.identity?.lastName, cipher.identity?.decLastName],
    [cipher.identity?.username, cipher.identity?.decUsername],
    [cipher.identity?.company, cipher.identity?.decCompany],
    [cipher.identity?.ssn, cipher.identity?.decSsn],
    [cipher.identity?.passportNumber, cipher.identity?.decPassportNumber],
    [cipher.identity?.licenseNumber, cipher.identity?.decLicenseNumber],
    [cipher.identity?.email, cipher.identity?.decEmail],
    [cipher.identity?.phone, cipher.identity?.decPhone],
    [cipher.identity?.address1, cipher.identity?.decAddress1],
    [cipher.identity?.address2, cipher.identity?.decAddress2],
    [cipher.identity?.address3, cipher.identity?.decAddress3],
    [cipher.identity?.city, cipher.identity?.decCity],
    [cipher.identity?.state, cipher.identity?.decState],
    [cipher.identity?.postalCode, cipher.identity?.decPostalCode],
    [cipher.identity?.country, cipher.identity?.decCountry],
    [cipher.sshKey?.privateKey, cipher.sshKey?.decPrivateKey],
    [cipher.sshKey?.publicKey, cipher.sshKey?.decPublicKey],
    [cipher.sshKey?.keyFingerprint || cipher.sshKey?.fingerprint, cipher.sshKey?.decFingerprint],
    [cipher.bankAccount?.bankName, cipher.bankAccount?.decBankName],
    [cipher.bankAccount?.nameOnAccount, cipher.bankAccount?.decNameOnAccount],
    [cipher.bankAccount?.accountType, cipher.bankAccount?.decAccountType],
    [cipher.bankAccount?.accountNumber, cipher.bankAccount?.decAccountNumber],
    [cipher.bankAccount?.routingNumber, cipher.bankAccount?.decRoutingNumber],
    [cipher.bankAccount?.branchNumber, cipher.bankAccount?.decBranchNumber],
    [cipher.bankAccount?.pin, cipher.bankAccount?.decPin],
    [cipher.bankAccount?.swiftCode, cipher.bankAccount?.decSwiftCode],
    [cipher.bankAccount?.iban, cipher.bankAccount?.decIban],
    [cipher.bankAccount?.bankContactPhone, cipher.bankAccount?.decBankContactPhone],
    [cipher.driversLicense?.firstName, cipher.driversLicense?.decFirstName],
    [cipher.driversLicense?.middleName, cipher.driversLicense?.decMiddleName],
    [cipher.driversLicense?.lastName, cipher.driversLicense?.decLastName],
    [cipher.driversLicense?.dateOfBirth, cipher.driversLicense?.decDateOfBirth],
    [cipher.driversLicense?.licenseNumber, cipher.driversLicense?.decLicenseNumber],
    [cipher.driversLicense?.issuingCountry, cipher.driversLicense?.decIssuingCountry],
    [cipher.driversLicense?.issuingState, cipher.driversLicense?.decIssuingState],
    [cipher.driversLicense?.issueDate, cipher.driversLicense?.decIssueDate],
    [cipher.driversLicense?.expirationDate, cipher.driversLicense?.decExpirationDate],
    [cipher.driversLicense?.issuingAuthority, cipher.driversLicense?.decIssuingAuthority],
    [cipher.driversLicense?.licenseClass, cipher.driversLicense?.decLicenseClass],
    [cipher.passport?.surname, cipher.passport?.decSurname],
    [cipher.passport?.givenName, cipher.passport?.decGivenName],
    [cipher.passport?.dateOfBirth, cipher.passport?.decDateOfBirth],
    [cipher.passport?.sex, cipher.passport?.decSex],
    [cipher.passport?.birthPlace, cipher.passport?.decBirthPlace],
    [cipher.passport?.nationality, cipher.passport?.decNationality],
    [cipher.passport?.issuingCountry, cipher.passport?.decIssuingCountry],
    [cipher.passport?.passportNumber, cipher.passport?.decPassportNumber],
    [cipher.passport?.passportType, cipher.passport?.decPassportType],
    [cipher.passport?.nationalIdentificationNumber, cipher.passport?.decNationalIdentificationNumber],
    [cipher.passport?.issuingAuthority, cipher.passport?.decIssuingAuthority],
    [cipher.passport?.issueDate, cipher.passport?.decIssueDate],
    [cipher.passport?.expirationDate, cipher.passport?.decExpirationDate],
    ...(cipher.fields || []).flatMap((field) => [
      [field.name, field.decName] as [unknown, unknown],
      [field.value, field.decValue] as [unknown, unknown],
    ]),
    ...(cipher.passwordHistory || []).map((entry) => [entry.password, entry.decPassword] as [unknown, unknown]),
  ];
}

export function hasUnresolvedEncryptedFields(cipher: Cipher): boolean {
  if (cipher.unresolved) return true;
  if (looksLikeCipherString(cipher.name || '') && !String(cipher.decName || '').trim()) return true;
  return encryptedFieldPairs(cipher).some(([raw, decrypted]) => !isResolvedEncryptedField(raw, decrypted));
}

// Repair encrypted bytes directly. Rebuilding a user-editable draft would
// normalize empty strings, whitespace, URL lists and future client metadata.
async function rewrapLegacyFields(
  cipher: Cipher,
  userEnc: Uint8Array,
  userMac: Uint8Array,
  { enc, mac }: { enc: Uint8Array; mac: Uint8Array }
): Promise<Map<string, string> | null> {
  const replacements = new Map<string, string>();
  const fields = new Set(encryptedFieldPairs(cipher).map(([raw]) => raw));
  for (const field of fields) {
    if (!field) continue;
    if (typeof field !== 'string' || !field.startsWith('2.')) return null;
    try {
      await decryptBw(field, enc, mac);
      continue;
    } catch {
      // Only migrate a field that authenticates under the user key.
    }
    try {
      const original = await decryptBw(field, userEnc, userMac);
      const encrypted = await encryptBw(original, enc, mac);
      const check = await decryptBw(encrypted, enc, mac);
      if (check.length !== original.length || !check.every((byte, i) => byte === original[i])) return null;
      replacements.set(field, encrypted);
    } catch {
      return null;
    }
  }
  return replacements;
}

function buildRewrappedPayload(cipher: Cipher, replacements: Map<string, string>): Record<string, unknown> {
  function replace(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(replace);
    if (!value || typeof value !== 'object') return value;
    const encrypted = stripDecodedObjectFields(value);
    for (const [key, raw] of Object.entries(encrypted)) {
      const decoded = key === 'keyFingerprint' ? 'decFingerprint' : `dec${key.charAt(0).toUpperCase()}${key.slice(1)}`;
      if (typeof raw === 'string' && Object.hasOwn(value, decoded)) {
        encrypted[key] = replacements.get(raw) ?? raw;
      } else if (raw && typeof raw === 'object') {
        encrypted[key] = replace(raw);
      }
    }
    return encrypted;
  }
  return {
    type: cipher.type, key: cipher.key, folderId: cipher.folderId ?? null,
    favorite: !!cipher.favorite, reprompt: cipher.reprompt ?? 0,
    name: replacements.get(cipher.name ?? '') ?? cipher.name,
    notes: replacements.get(cipher.notes ?? '') ?? cipher.notes,
    login: replace(cipher.login), card: replace(cipher.card), identity: replace(cipher.identity),
    sshKey: replace(cipher.sshKey), bankAccount: replace(cipher.bankAccount),
    driversLicense: replace(cipher.driversLicense), passport: replace(cipher.passport),
    fields: replace(cipher.fields), passwordHistory: replace(cipher.passwordHistory),
    lastKnownRevisionDate: cipher.revisionDate, preserveRevisionDate: true,
  };
}

// Keep each repair to one write. The item revision intentionally stays the same,
// so a second write built from the original snapshot could undo the first.
export async function repairVaultCiphers(
  authedFetch: AuthedFetch,
  session: SessionState,
  ciphers: Cipher[],
  mode: 'all' | 'keys' | 'uris' = 'all'
): Promise<number> {
  if (!session.symEncKey || !session.symMacKey || !ciphers?.length) return 0;
  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  let repaired = 0;
  for (const cipher of ciphers) {
    if (!cipher?.id || !cipher.revisionDate || cipher.login?.fido2Credentials?.length) continue;
    const checkKey = mode !== 'uris' && !!cipher.key;
    const checkUrls = cipher.type === 1 && !!cipher.login?.uris?.length;
    if (!checkKey && (!checkUrls || mode === 'keys')) continue;
    if (hasUnresolvedEncryptedFields(cipher)) continue;
    const keys = await getCipherKeys(cipher, userEnc, userMac);
    if (cipher.key && !keys.key?.startsWith('2.')) continue;
    const replacements = checkKey
      ? await rewrapLegacyFields(cipher, userEnc, userMac, keys)
      : new Map<string, string>();
    if (!replacements || (mode === 'keys' && !replacements.size)) continue;
    const login = checkUrls && cipher.login
      ? await repairCipherLoginUris(cipher.login, keys.enc, keys.mac, replacements)
      : null;
    if (!replacements.size && !login) continue;

    const payload = buildRewrappedPayload(login ? { ...cipher, login } : cipher, replacements);
    const resp = await authedFetch('/api/ciphers/' + encodeURIComponent(cipher.id), {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', [NODEWARDEN_WEB_REPAIR_HEADER]: '1' },
      body: JSON.stringify(payload),
    });
    // A stale, deleted or incompatible record must not stop unrelated repairs.
    if (resp.status === 400 || resp.status === 404 || resp.status === 409) continue;
    if (!resp.ok) throw createApiError(await parseErrorMessage(resp, t('txt_update_item_failed')), resp.status);
    repaired += 1;
  }
  return repaired;
}

export function repairCipherKeyMismatches(authedFetch: AuthedFetch, session: SessionState, ciphers: Cipher[]) {
  return repairVaultCiphers(authedFetch, session, ciphers, 'keys');
}

export function repairCipherUriChecksums(authedFetch: AuthedFetch, session: SessionState, ciphers: Cipher[]) {
  return repairVaultCiphers(authedFetch, session, ciphers, 'uris');
}

async function buildCipherPayload(
  session: SessionState,
  draft: VaultDraft,
  cipher: Cipher | null,
  { importing = false } = {}
): Promise<Record<string, unknown>> {
  if (!session.symEncKey || !session.symMacKey) throw new Error('Vault key unavailable');
  const userEnc = base64ToBytes(session.symEncKey);
  const userMac = base64ToBytes(session.symMacKey);
  const keys = await getCipherKeys(cipher, userEnc, userMac);
  if (cipher?.key && !keys.key) throw new Error(t('txt_decrypt_failed_2'));
  const type = Number(draft.type || cipher?.type || 1);
  const now = new Date().toISOString();

  const payload: Record<string, unknown> = {
    type,
    favorite: !!draft.favorite,
    folderId: asNullable(draft.folderId),
    reprompt: draft.reprompt ? 1 : 0,
    name: await encryptTextValue(draft.name, keys.enc, keys.mac),
    notes: await encryptTextValue(draft.notes, keys.enc, keys.mac),
    login: null,
    card: null,
    identity: null,
    secureNote: null,
    sshKey: null,
    bankAccount: null,
    driversLicense: null,
    passport: null,
    fields: await encryptCustomFields(draft.customFields || [], keys.enc, keys.mac, importing),
    passwordHistory: type === 1 && cipher
      ? await buildUpdatedPasswordHistory(cipher, draft, keys.enc, keys.mac)
      : await encryptPasswordHistory(importing ? draft.importedPasswordHistory : cipher?.passwordHistory, keys.enc, keys.mac),
  };

  if (cipher?.id) {
    payload.id = cipher.id;
    payload.key = keys.key;
    // Use the version captured when editing began, even if sync refreshed cipher.
    payload.lastKnownRevisionDate = draft.revisionDate ?? cipher.revisionDate;
  }

  if (type === 1) {
    const passwordChanged = String(cipher?.login?.decPassword || '') !== String(draft.loginPassword || '');
    const storedPasskeys = cipher?.login?.fido2Credentials;
    const existingLogin =
      cipher?.login && typeof cipher.login === 'object'
        ? { ...(cipher.login as Record<string, unknown>) }
        : {};
    delete existingLogin.decUsername;
    delete existingLogin.decPassword;
    delete existingLogin.decTotp;
    payload.login = {
      ...existingLogin,
      username: await encryptTextValue(draft.loginUsername, keys.enc, keys.mac),
      password: await encryptTextValue(draft.loginPassword, keys.enc, keys.mac),
      totp: await encryptTextValue(draft.loginTotp, keys.enc, keys.mac),
      passwordRevisionDate: passwordChanged ? now : existingLogin.passwordRevisionDate ?? null,
      fido2Credentials: await normalizeFido2Credentials(
        draft.loginFido2Credentials ?? storedPasskeys, keys.enc, keys.mac, storedPasskeys, importing
      ),
      uris: await encryptUris(draft.loginUris || [], keys.enc, keys.mac),
    };
  } else if (type === 3) {
    payload.card = {
      ...stripDecodedObjectFields(cipher?.card),
      cardholderName: await encryptTextValue(draft.cardholderName, keys.enc, keys.mac),
      number: await encryptTextValue(draft.cardNumber, keys.enc, keys.mac),
      brand: await encryptTextValue(draft.cardBrand, keys.enc, keys.mac),
      expMonth: await encryptTextValue(draft.cardExpMonth, keys.enc, keys.mac),
      expYear: await encryptTextValue(draft.cardExpYear, keys.enc, keys.mac),
      code: await encryptTextValue(draft.cardCode, keys.enc, keys.mac),
    };
  } else if (type === 4) {
    payload.identity = {
      ...stripDecodedObjectFields(cipher?.identity),
      title: await encryptTextValue(draft.identTitle, keys.enc, keys.mac),
      firstName: await encryptTextValue(draft.identFirstName, keys.enc, keys.mac),
      middleName: await encryptTextValue(draft.identMiddleName, keys.enc, keys.mac),
      lastName: await encryptTextValue(draft.identLastName, keys.enc, keys.mac),
      username: await encryptTextValue(draft.identUsername, keys.enc, keys.mac),
      company: await encryptTextValue(draft.identCompany, keys.enc, keys.mac),
      ssn: await encryptTextValue(draft.identSsn, keys.enc, keys.mac),
      passportNumber: await encryptTextValue(draft.identPassportNumber, keys.enc, keys.mac),
      licenseNumber: await encryptTextValue(draft.identLicenseNumber, keys.enc, keys.mac),
      email: await encryptTextValue(draft.identEmail, keys.enc, keys.mac),
      phone: await encryptTextValue(draft.identPhone, keys.enc, keys.mac),
      address1: await encryptTextValue(draft.identAddress1, keys.enc, keys.mac),
      address2: await encryptTextValue(draft.identAddress2, keys.enc, keys.mac),
      address3: await encryptTextValue(draft.identAddress3, keys.enc, keys.mac),
      city: await encryptTextValue(draft.identCity, keys.enc, keys.mac),
      state: await encryptTextValue(draft.identState, keys.enc, keys.mac),
      postalCode: await encryptTextValue(draft.identPostalCode, keys.enc, keys.mac),
      country: await encryptTextValue(draft.identCountry, keys.enc, keys.mac),
    };
  } else if (type === 5) {
    // All three encrypted strings are required, including empty public fields.
    const encryptSsh = (value: string) => encryptBw(new TextEncoder().encode(value ?? ''), keys.enc, keys.mac);
    const encryptedFingerprint = await encryptSsh(draft.sshFingerprint);
    payload.sshKey = {
      ...stripDecodedObjectFields(cipher?.sshKey),
      privateKey: await encryptSsh(draft.sshPrivateKey),
      publicKey: await encryptSsh(draft.sshPublicKey),
      keyFingerprint: encryptedFingerprint,
      fingerprint: encryptedFingerprint,
    };
  } else if (type === 6) {
    payload.bankAccount = await encryptObjectFields(
      cipher?.bankAccount,
      [
        ['bankName', 'bankName'],
        ['nameOnAccount', 'bankNameOnAccount'],
        ['accountType', 'bankAccountType'],
        ['accountNumber', 'bankAccountNumber'],
        ['routingNumber', 'bankRoutingNumber'],
        ['branchNumber', 'bankBranchNumber'],
        ['pin', 'bankPin'],
        ['swiftCode', 'bankSwiftCode'],
        ['iban', 'bankIban'],
        ['bankContactPhone', 'bankContactPhone'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 7) {
    payload.driversLicense = await encryptObjectFields(
      cipher?.driversLicense,
      [
        ['firstName', 'licenseFirstName'],
        ['middleName', 'licenseMiddleName'],
        ['lastName', 'licenseLastName'],
        ['dateOfBirth', 'licenseDateOfBirth'],
        ['licenseNumber', 'licenseNumber'],
        ['issuingCountry', 'licenseIssuingCountry'],
        ['issuingState', 'licenseIssuingState'],
        ['issueDate', 'licenseIssueDate'],
        ['expirationDate', 'licenseExpirationDate'],
        ['issuingAuthority', 'licenseIssuingAuthority'],
        ['licenseClass', 'licenseClass'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 8) {
    payload.passport = await encryptObjectFields(
      cipher?.passport,
      [
        ['surname', 'passportSurname'],
        ['givenName', 'passportGivenName'],
        ['dateOfBirth', 'passportDateOfBirth'],
        ['sex', 'passportSex'],
        ['birthPlace', 'passportBirthPlace'],
        ['nationality', 'passportNationality'],
        ['issuingCountry', 'passportIssuingCountry'],
        ['passportNumber', 'passportNumber'],
        ['passportType', 'passportType'],
        ['nationalIdentificationNumber', 'passportNationalIdentificationNumber'],
        ['issuingAuthority', 'passportIssuingAuthority'],
        ['issueDate', 'passportIssueDate'],
        ['expirationDate', 'passportExpirationDate'],
      ],
      draft,
      keys.enc,
      keys.mac
    );
  } else if (type === 2) {
    payload.secureNote = { ...stripDecodedObjectFields(cipher?.secureNote), type: 0 };
  }

  return payload;
}

export async function buildCipherImportPayload(session: SessionState, draft: VaultDraft): Promise<Record<string, unknown>> {
  const payload = await buildCipherPayload(session, draft, null, { importing: true });
  const dates = draft.importedDates;
  if (dates?.creationDate) payload.creationDate = dates.creationDate;
  if (dates?.revisionDate) payload.revisionDate = dates.revisionDate;
  if (dates?.archivedDate) payload.archivedDate = dates.archivedDate;
  if (payload.login && dates?.passwordRevisionDate !== undefined) {
    (payload.login as CipherLoginData).passwordRevisionDate = dates.passwordRevisionDate;
  }
  return payload;
}

export async function createCipher(
  authedFetch: AuthedFetch,
  session: SessionState,
  draft: VaultDraft
): Promise<Cipher> {
  const payload = await buildCipherPayload(session, draft, null);

  const resp = await authedFetch('/api/ciphers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw new Error('Create item failed');
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw new Error('Create item failed');
  return body;
}

export async function updateCipher(
  authedFetch: AuthedFetch,
  session: SessionState,
  cipher: Cipher,
  draft: VaultDraft,
  extraPayload?: Record<string, unknown>,
  options?: { webRepair?: boolean }
): Promise<Cipher> {
  if (draft.id && draft.id !== cipher.id) {
    throw createApiError(t('txt_item_changed_elsewhere'), 400);
  }
  const payload = await buildCipherPayload(session, draft, cipher);
  if (extraPayload) {
    Object.assign(payload, extraPayload);
  }

  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipher.id)}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...(options?.webRepair ? { [NODEWARDEN_WEB_REPAIR_HEADER]: '1' } : {}),
    },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw createApiError(await parseErrorMessage(resp, t('txt_update_item_failed')), resp.status);
  return (await parseJson<Cipher>(resp))!;
}

export async function deleteCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipherId)}/delete`, { method: 'PUT' });
  if (!resp.ok) throw new Error('Delete item failed');
  return (await parseJson<Cipher>(resp))!;
}

export async function permanentDeleteCipher(authedFetch: AuthedFetch, cipherId: string): Promise<void> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/delete`, { method: 'DELETE' });
  if (!resp.ok) throw new Error('Permanent delete item failed');
}

export async function archiveCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/archive`, { method: 'PUT' });
  if (!resp.ok) throw new Error('Archive item failed');
  return (await parseJson<Cipher>(resp))!;
}

export async function unarchiveCipher(authedFetch: AuthedFetch, cipherId: string): Promise<Cipher> {
  const id = String(cipherId || '').trim();
  if (!id) throw new Error('Cipher id is required');
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(id)}/unarchive`, { method: 'PUT' });
  if (!resp.ok) throw new Error('Unarchive item failed');
  return (await parseJson<Cipher>(resp))!;
}

export async function bulkDeleteCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk delete failed');
  }
}

export async function bulkArchiveCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/archive', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk archive failed');
  }
}

export async function bulkPermanentDeleteCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/delete-permanent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk permanent delete failed');
  }
}

export async function bulkRestoreCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk restore failed');
  }
}

export async function bulkUnarchiveCiphers(authedFetch: AuthedFetch, ids: string[]): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/unarchive', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk }),
    });
    if (!resp.ok) throw new Error('Bulk unarchive failed');
  }
}

export async function bulkMoveCiphers(
  authedFetch: AuthedFetch,
  ids: string[],
  folderId: string | null
): Promise<void> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  for (const chunk of chunkArray(uniqueIds, BULK_API_CHUNK_SIZE)) {
    const resp = await authedFetch('/api/ciphers/move', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: chunk, folderId }),
    });
    if (!resp.ok) throw new Error('Bulk move failed');
  }
}
