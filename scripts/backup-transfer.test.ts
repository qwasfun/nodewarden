import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { createTestDatabase } from './test-d1';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { handleAdminRoute } from '../src/router-admin';
import { buildCompleteAdminBackupExport, importAdminBackup } from '../webapp/src/lib/api/backup';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import {
  executeConfiguredBackup,
  handleDownloadAdminBackupAttachment,
  importAndAuditRemoteBackupFile,
} from '../src/handlers/backup';
import { AuthService } from '../src/services/auth';
import { saveBackupSettings } from '../src/services/backup-config';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

const owner = crypto.randomUUID();
const attachmentId = crypto.randomUUID();
const cipherId = crypto.randomUUID();
const sendId = crypto.randomUUID();
const fileId = crypto.randomUUID();
const attachmentKey = `${cipherId}/${attachmentId}`;
const sendKey = `sends/${sendId}/${fileId}`;
const attachmentBytes = new Uint8Array([1, 2, 3]);
const sendBytes = new Uint8Array([4, 5, 6, 7]);

async function fixture(ctx: TestContext, provider: 'webdav' | 's3' = 'webdav') {
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  const files = new Map([[attachmentKey, attachmentBytes], [sendKey, sendBytes]]);
  const batches: string[][] = [];
  const env = {
    DB, JWT_SECRET: crypto.randomUUID(),
    ATTACHMENTS: {
      async get(key: string) {
        const value = files.get(key);
        return value && { body: new Response(value).body, size: value.byteLength };
      },
      async put(key: string, value: Uint8Array) { files.set(key, value); },
      async delete(key: string) { files.delete(key); },
    },
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (id: string) => id,
      get: () => ({
        fetch(url: string, init: RequestInit) {
          if (url.endsWith('/download-remote-attachment-batch')) batches.push(JSON.parse(String(init.body)).blobNames);
          return runner.fetch(new Request(url, init));
        },
      }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (id: string) => id,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const runner = new BackupTransferRunner({} as DurableObjectState, env);
  const password = crypto.randomUUID();
  const verifier = await new AuthService(env).hashPasswordServer(password);
  const now = new Date().toISOString();
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    ?, 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).run(owner, verifier, now, now);
  const storage = new StorageService(DB);
  await storage.saveCipher({
    id: cipherId, userId: owner, type: 1, favorite: false, name: 'login', notes: null,
    folderId: null, key: null, createdAt: now, updatedAt: now, deletedAt: null,
  });
  await storage.saveAttachment({ id: attachmentId, cipherId, fileName: 'file', size: 3, sizeName: '3 B', key: null });
  await storage.saveSend({
    id: sendId, userId: owner, type: 1, key: 'key', name: 'send', notes: null,
    data: JSON.stringify({ id: fileId, size: sendBytes.length, fileName: 'file' }),
    passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 2, emails: null,
    accessCount: 0, maxAccessCount: null, disabled: false, hideEmail: null, createdAt: now,
    updatedAt: now, expirationDate: null, deletionDate: new Date(Date.now() + 86400000).toISOString(),
  });
  const destination = createBackupDestinationRecord(provider, 1);
  destination.includeAttachments = true;
  const endpoint = 'https://backup.example.test';
  destination.destination = provider === 'webdav'
    ? { baseUrl: endpoint, remotePath: 'vault', username: 'test', password }
    : { endpoint, bucket: 'backup', rootPath: 'vault', region: 'auto', addressingStyle: 'path-style', accessKeyId: 'test', secretAccessKey: password };
  destination.schedule.retentionCount = null;
  await saveBackupSettings(storage, env, { destinations: [destination] });

  // Keep real transfer handlers and provider path handling, replacing only the network.
  const remote = new Map<string, Uint8Array>();
  const uploads: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(new URL(url).origin, endpoint);
    const path = new URL(url).pathname;
    if (init.method === 'MKCOL') return new Response(null, { status: 201 });
    if (init.method === 'PUT') {
      uploads.push(path);
      remote.set(path, new Uint8Array(await new Response(init.body).arrayBuffer()));
      return new Response(null, { status: 201 });
    }
    const value = remote.get(path);
    if (!value) return new Response(null, { status: 404 });
    if (init.method === 'HEAD') return new Response(null, { headers: { 'Content-Length': String(value.length) } });
    assert.equal(init.method, 'GET');
    return new Response(value);
  });
  return { env, storage, runner, password, files, batches, remote, uploads, destination };
}

test('local backup downloads include Send blobs and keep the same admin verification and path restrictions', async (ctx) => {
  const { env, storage, password } = await fixture(ctx);
  const admin = (await storage.getUserById(owner))!;
  const download = (blobName: string, masterPasswordHash = password, actor = admin) =>
    handleDownloadAdminBackupAttachment(new Request('https://vault.example.test/api/admin/backup/blob', {
      method: 'POST', body: JSON.stringify({ blobName, masterPasswordHash }),
    }), env, actor);
  assert.equal((await download(sendKey, password, { ...admin, role: 'user' })).status, 403);
  assert.equal((await download(sendKey, '')).status, 400);
  assert.equal((await download('other/id/file')).status, 400);
  assert.equal((await download('sends/../file')).status, 400);
  for (const [key, bytes] of [[attachmentKey, attachmentBytes], [sendKey, sendBytes]] as const) {
    const response = await download(key);
    assert.equal(response.status, 200);
    assert.deepEqual(new Uint8Array(await response.arrayBuffer()), bytes);
  }
});

test('the Web Vault can upload its completed ZIP and recover both kinds of file via admin routes', async (ctx) => {
  const { env, storage, password, files } = await fixture(ctx);
  const admin = (await storage.getUserById(owner))!;
  const fetchAdmin = async (path: string, init?: RequestInit) => {
    const request = new Request(new URL(path, 'https://vault.example.test'), init);
    const response = await handleAdminRoute(request, env, admin, path, request.method);
    assert.ok(response);
    return response;
  };
  const archive = await buildCompleteAdminBackupExport(fetchAdmin, password, true);
  const original = await storage.getSend(sendId);
  await storage.deleteSend(sendId, owner);
  await storage.deleteCipher(cipherId, owner);
  files.clear();
  const zip = new File([archive.bytes], archive.fileName, { type: archive.mimeType });
  const result = await importAdminBackup(fetchAdmin, password, zip);
  assert.equal(result.imported.sendFiles, 1);
  assert.equal(result.imported.attachmentFiles, 1);
  assert.deepEqual(await storage.getSend(sendId), original);
  assert.deepEqual(files.get(sendKey), sendBytes);
  assert.deepEqual(files.get(attachmentKey), attachmentBytes);
});

for (const provider of ['webdav', 's3'] as const) {
  test(`${provider} uploads Send files once, then restores them together with regular attachments`, async (ctx) => {
    const { env, storage, remote, uploads, files, destination, batches } = await fixture(ctx, provider);
    const prefix = provider === 's3' ? '/backup' : '';
    await executeConfiguredBackup(env, storage, owner, 'manual');
    const backup = await executeConfiguredBackup(env, storage, null, 'scheduled');
    for (const [key, bytes] of files) {
      const path = `${prefix}/vault/attachments/${key}`;
      assert.equal(uploads.filter((name) => name === path).length, 1, path);
      assert.deepEqual(remote.get(path), bytes);
    }
    const archive = remote.get(`${prefix}/${backup.remotePath}`)!;
    await storage.deleteSend(sendId, owner);
    await storage.deleteCipher(cipherId, owner);
    files.clear();
    const { result } = await importAndAuditRemoteBackupFile(env, storage, owner, {
      ...backup, provider, contentType: 'application/zip', bytes: archive,
    }, destination, backup.fileName, false, false);
    assert.equal(result.imported.attachmentFiles, 1);
    assert.equal(result.imported.sendFiles, 1);
    assert.equal((await storage.getSend(sendId))?.name, 'send');
    assert.deepEqual(files.get(sendKey), sendBytes);
    assert.deepEqual(files.get(attachmentKey), attachmentBytes);
    assert.equal(batches.length, 1);
    assert.deepEqual(new Set(batches[0]), new Set([attachmentKey, sendKey]));
  });
}

test('single remote file fallback accepts Send paths but rejects unrelated nested keys', async (ctx) => {
  const { runner, remote, destination } = await fixture(ctx);
  remote.set(`/vault/attachments/${sendKey}`, sendBytes);
  const download = (blobName: string) => runner.fetch(new Request('https://backup-transfer/internal/download-remote-attachment', {
    method: 'POST', body: JSON.stringify({ destination, blobName }),
  }));
  assert.equal((await download('other/id/file')).status, 400);
  const response = await download(sendKey);
  assert.equal(response.status, 200);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), sendBytes);
});

test('a truncated Send upload cannot publish a remote snapshot or advance its incremental index', async (ctx) => {
  const { env, storage, files, uploads } = await fixture(ctx);
  files.set(sendKey, sendBytes.slice(1));
  await assert.rejects(executeConfiguredBackup(env, storage, owner, 'manual'), /size mismatch/i);
  assert.deepEqual(uploads, [`/vault/attachments/${attachmentKey}`]);
});

test('a large remote Send does not get packed in a batch ZIP with other blobs', async (ctx) => {
  const { env, storage, files, destination, remote, batches } = await fixture(ctx);
  const large = new Uint8Array(9 * 1024 * 1024);
  files.set(sendKey, large);
  const send = (await storage.getSend(sendId))!;
  await storage.saveSend({ ...send, data: JSON.stringify({ ...JSON.parse(send.data), size: large.length }) });
  const backup = await executeConfiguredBackup(env, storage, owner, 'manual');
  const archive = remote.get('/' + backup.remotePath)!;
  files.clear();
  const { result } = await importAndAuditRemoteBackupFile(env, storage, owner, {
    ...backup, provider: 'webdav', contentType: 'application/zip', bytes: archive,
  }, destination, backup.fileName, true, false);
  assert.equal(result.imported.sendFiles, 1);
  assert.equal(files.get(sendKey)?.length, large.length);
  assert.equal(batches.flat().includes(sendKey), false);
});
