import assert from 'node:assert/strict';
import { createTestDatabase } from './test-d1';
import test, { type TestContext } from 'node:test';
import { unzipSync, zipSync } from 'fflate';
import type { Env } from '../src/types';
import { buildBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes, importRemoteBackupArchiveBytes } from '../src/services/backup-import';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';

const owner = '00000000-0000-4000-8000-000000000001';
const id = '00000000-0000-4000-8000-000000000002';
const fileId = '00000000-0000-4000-8000-000000000003';
const extraId = '00000000-0000-4000-8000-000000000006';
const key = `${id}/${fileId}`;
const revision = '2026-01-01T00:00:00.001Z';
const bytes = new Uint8Array([1, 2, 3]);

async function fixture(ctx: TestContext, includeExtraFile = false) {
  let beforeSwap: (() => Promise<void>) | undefined;
  const { sqlite, DB } = createTestDatabase(ctx, async (statements) => {
    if (beforeSwap && statements.includes('DELETE FROM ciphers')) {
      const write = beforeSwap;
      beforeSwap = undefined;
      await write();
    }
  });
  const files = new Map([[key, bytes]]);
  const bucket = {
    async put(name: string, value: Uint8Array) { files.set(name, value); },
    async delete(name: string) { files.delete(name); },
    async get(name: string) {
      const value = files.get(name);
      return value ? { body: new Response(value).body, size: value.byteLength } : null;
    },
  };
  const env = { DB, ATTACHMENTS: bucket } as unknown as Env;
  await ensureStorageSchema(env.DB);
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    'fixture', 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).run(owner, revision, revision);
  const storage = new StorageService(env.DB);
  const base = {
    id, userId: owner, type: 1, favorite: false, name: 'backup', notes: null, folderId: null,
    key: null, login: { password: 'initial' }, createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  await storage.saveAttachment({ id: fileId, cipherId: id, fileName: 'file', size: 3, sizeName: '3 B', key: null });
  if (includeExtraFile) {
    await storage.saveAttachment({ id: extraId, cipherId: id, fileName: 'extra', size: 3, sizeName: '3 B', key: null });
  }
  const archive = await buildBackupArchive(env);
  if (includeExtraFile) await storage.deleteAttachment(extraId);
  const zip = unzipSync(archive.bytes);
  zip[`attachments/${key}.bin`] = bytes;
  if (includeExtraFile) zip[`attachments/${id}/${extraId}.bin`] = bytes;
  const local = zipSync(zip);
  const remote = archive.bytes;
  await storage.saveCipher({ ...base, name: 'live' });
  async function assertLive() {
    assert.equal((await storage.getCipher(id))?.name, 'live');
    assert.equal((await storage.getAttachment(fileId))?.cipherId, id);
    assert.deepEqual(files.get(key), bytes);
  }
  function writeBeforeSwap(write: () => Promise<void>) { beforeSwap = write; }
  return { storage, env, base, bucket, files, local, remote, assertLive, writeBeforeSwap };
}

test('replacement aborts if local storage cannot write a backup file', async (ctx) => {
  const f = await fixture(ctx, true);
  const put = ctx.mock.method(f.bucket, 'put', async () => { throw new Error('storage unavailable'); });
  await assert.rejects(importBackupArchiveBytes(f.local, f.env, owner, true), /attachment/i);
  assert.ok(put.mock.calls.some(({ arguments: [path] }) => path === `${id}/${extraId}`));
  await f.assertLive();
});

test('replacement aborts when the remote backup file is missing', async (ctx) => {
  const f = await fixture(ctx);
  await assert.rejects(importRemoteBackupArchiveBytes(f.remote, f.env, owner, true, {
    loadAttachment: async () => null,
  }), /attachment/i);
  await f.assertLive();
});

test('replacement never silently skips attachments when storage is unconfigured', async (ctx) => {
  const f = await fixture(ctx);
  await assert.rejects(importBackupArchiveBytes(f.local, { ...f.env, ATTACHMENTS: undefined }, owner, true), /attachment/i);
  await f.assertLive();
});

test('successful replacement restores the backed up entry and its file', async (ctx) => {
  const f = await fixture(ctx);
  const { result } = await importBackupArchiveBytes(f.local, f.env, owner, true);
  assert.equal(result.skipped.attachments, 0);
  assert.equal(result.imported.attachmentFiles, 1);
  assert.equal((await f.storage.getCipher(id))?.name, 'backup');
  assert.ok(await f.storage.getAttachment(fileId));
  assert.deepEqual(f.files.get(key), bytes);
});

for (const source of ['local', 'remote']) {
  test(`${source} restore without replacement protects a new entry even at the batch boundary`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.deleteCipher(id, owner);
    f.files.clear();
    const newId = '00000000-0000-4000-8000-000000000004';
    f.writeBeforeSwap(() => f.storage.saveCipher({ ...f.base, id: newId, name: 'just added' }));
    const restore = source === 'local'
      ? importBackupArchiveBytes(f.local, f.env, owner, false)
      : importRemoteBackupArchiveBytes(f.remote, f.env, owner, false, { loadAttachment: async () => bytes });
    await assert.rejects(restore, /fresh instance/i);
    assert.equal((await f.storage.getCipher(newId))?.name, 'just added');
    assert.equal(await f.storage.getCipher(id), null);
    assert.equal(f.files.size, 0);
  });
}

test('replacement aborts on an intervening edit to an existing entry', async (ctx) => {
  const f = await fixture(ctx);
  f.writeBeforeSwap(() => f.storage.saveCipher({
    ...f.base, name: 'just changed', updatedAt: '2026-03-01T00:00:00.001Z',
  }));
  await assert.rejects(importBackupArchiveBytes(f.local, f.env, owner, true), /changed/i);
  assert.equal((await f.storage.getCipher(id))?.name, 'just changed');
  assert.deepEqual(f.files.get(key), bytes);
});

test('a different file at a live attachment key is never overwritten before commit', async (ctx) => {
  const f = await fixture(ctx);
  const other = new Uint8Array([7, 8, 9]);
  await assert.rejects(importRemoteBackupArchiveBytes(f.remote, f.env, owner, true, {
    loadAttachment: async () => other,
  }), /attachment/i);
  await f.assertLive();
});

test('a truncated remote file cannot replace an attachment', async (ctx) => {
  const f = await fixture(ctx);
  f.files.clear();
  await assert.rejects(importRemoteBackupArchiveBytes(f.remote, f.env, owner, true, {
    loadAttachment: async () => bytes.slice(0, 1),
  }), /attachment/i);
  assert.equal((await f.storage.getCipher(id))?.name, 'live');
  assert.equal(f.files.size, 0);
});

test('remote replacement reuses identical blobs and restores missing files', async (ctx) => {
  const f = await fixture(ctx, true);
  const put = ctx.mock.method(f.bucket, 'put');
  const { result } = await importRemoteBackupArchiveBytes(f.remote, f.env, owner, true, {
    loadAttachment: async () => bytes,
  });
  assert.equal(result.imported.attachmentFiles, 2);
  assert.deepEqual(put.mock.calls.map(({ arguments: [path] }) => path), [`${id}/${extraId}`]);
  assert.deepEqual(f.files.get(key), bytes);
  assert.deepEqual(f.files.get(`${id}/${extraId}`), bytes);
  assert.ok(await f.storage.getAttachment(extraId));
});

test('a second restore cannot take over the active restore’s staging tables or files', async (ctx) => {
  const f = await fixture(ctx, true);
  const result = await importBackupArchiveBytes(f.local, f.env, owner, true, async ({ step }) => {
    if (step !== 'local_finalize') return;
    await assert.rejects(importRemoteBackupArchiveBytes(f.remote, f.env, owner, true, {
      loadAttachment: async () => bytes,
    }), /in progress/i);
    await f.assertLive();
  });
  assert.equal(result.result.imported.attachments, 2);
  assert.deepEqual(f.files.get(`${id}/${extraId}`), bytes);
});

test('failed staging removes only new files and permits a clean retry', async (ctx) => {
  const f = await fixture(ctx, true);
  await assert.rejects(importBackupArchiveBytes(f.local, f.env, owner, true, ({ step }) => {
    if (step === 'local_finalize') throw new Error('interrupted');
  }), /interrupted/);
  await f.assertLive();
  assert.equal(f.files.size, 1);
  await importBackupArchiveBytes(f.local, f.env, owner, true);
  assert.equal(f.files.size, 2);
});

test('a fresh import still reports skipped attachments without configured storage', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.deleteCipher(id, owner);
  f.files.clear();
  const { result } = await importBackupArchiveBytes(f.local, { ...f.env, ATTACHMENTS: undefined }, owner, false);
  assert.equal(result.skipped.attachments, 1);
  assert.equal(result.imported.attachments, 0);
  assert.equal(result.imported.ciphers, 1);
  assert.equal(await f.storage.getAttachment(fileId), null);
});
