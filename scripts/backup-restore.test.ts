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

function sampleSend(type: 0 | 1 = 0) {
  return {
    id: type === 0 ? extraId : '00000000-0000-4000-8000-000000000009',
    userId: owner, type, name: 'encrypted-name', notes: 'encrypted-notes', key: 'encrypted-key',
    data: JSON.stringify(type === 0 ? { text: 'encrypted-text', hidden: true } : { id: fileId, size: 3, fileName: 'encrypted' }),
    authType: 1, passwordHash: 'fixture-hash', passwordSalt: 'fixture-salt', passwordIterations: 100000,
    emails: null, maxAccessCount: 5, accessCount: 2, disabled: true, hideEmail: false,
    createdAt: revision, updatedAt: revision,
    expirationDate: '2098-01-03T00:00:00.000Z', deletionDate: '2098-01-04T00:00:00.000Z',
  };
}

test('a database-only backup restores a text Send with the same sharing limits, credentials and dates', async (ctx) => {
  const f = await fixture(ctx);
  const send = sampleSend();
  await f.storage.saveSend(send);
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  await f.storage.deleteSend(send.id, owner);
  const { result } = await importBackupArchiveBytes(archive.bytes, f.env, owner, true);
  assert.deepEqual(await f.storage.getSend(send.id), send);
  assert.equal(result.imported.sends, 1);
  assert.equal(result.imported.sendFiles, 0);
});

async function sendFileFixture(ctx: TestContext) {
  const f = await fixture(ctx);
  const send = sampleSend(1);
  const sendKey = `sends/${send.id}/${fileId}`;
  const file = new Uint8Array([8, 7, 6]);
  await f.storage.saveSend(send);
  f.files.set(sendKey, file);
  const archive = await buildBackupArchive(f.env);
  const zip = unzipSync(archive.bytes);
  zip[`attachments/${key}.bin`] = bytes;
  zip[`${sendKey}.bin`] = file;
  await f.storage.deleteSend(send.id, owner);
  f.files.delete(sendKey);
  return { ...f, send, sendKey, file, archive, zip };
}

for (const source of ['local', 'remote']) {
  test(`${source} restores a file Send and a vault attachment as distinct objects`, async (ctx) => {
    const f = await sendFileFixture(ctx);
    assert.deepEqual(f.archive.manifest.sendFileBlobs, [{
      sendId: f.send.id, fileId, blobName: f.sendKey, sizeBytes: 3,
    }]);
    const { result } = source === 'local'
      ? await importBackupArchiveBytes(zipSync(f.zip), f.env, owner, true)
      : await importRemoteBackupArchiveBytes(f.archive.bytes, f.env, owner, true, {
        loadAttachment: async (name) => name === f.sendKey ? f.file : name === key ? bytes : null,
      });
    assert.equal(result.imported.attachmentFiles, 1);
    assert.equal(result.imported.sendFiles, 1);
    assert.deepEqual(await f.storage.getSend(f.send.id), f.send);
    assert.deepEqual(f.files.get(f.sendKey), f.file);
    assert.deepEqual(f.files.get(key), bytes);
  });
}

test('replacing from a legacy archive retains existing Sends and their files for the same account', async (ctx) => {
  const f = await fixture(ctx);
  const zip = unzipSync(f.local);
  const manifest = JSON.parse(new TextDecoder().decode(zip['manifest.json']));
  delete manifest.sendFileBlobs;
  delete manifest.blobSummary.sendFiles;
  zip['manifest.json'] = new TextEncoder().encode(JSON.stringify(manifest));
  const text = sampleSend();
  const file = sampleSend(1);
  await f.storage.saveSend(text);
  await f.storage.saveSend(file);
  const sendKey = `sends/${file.id}/${fileId}`;
  f.files.set(sendKey, bytes);
  await importBackupArchiveBytes(zipSync(zip), f.env, owner, true);
  assert.deepEqual(await f.storage.getSend(text.id), text);
  assert.deepEqual(await f.storage.getSend(file.id), file);
  assert.deepEqual(f.files.get(sendKey), bytes);
  assert.equal((await f.storage.getCipher(id))?.name, 'backup');
});

test('a text-only snapshot preserves existing file Sends without adding them to a new instance', async (ctx) => {
  const f = await fixture(ctx);
  const text = sampleSend();
  const file = sampleSend(1);
  await f.storage.saveSend(text);
  await f.storage.saveSend(file);
  const sendKey = `sends/${file.id}/${fileId}`;
  f.files.set(sendKey, bytes);
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  assert.equal(archive.manifest.tableCounts.sends, 1);
  assert.equal(archive.manifest.sendFileBlobs?.length, 0);
  await f.storage.deleteSend(text.id, owner);
  await importBackupArchiveBytes(archive.bytes, f.env, owner, true);
  assert.deepEqual(await f.storage.getSend(text.id), text);
  assert.deepEqual(await f.storage.getSend(file.id), file);
  assert.deepEqual(f.files.get(sendKey), bytes);
  const target = await fixture(ctx);
  await target.storage.deleteCipher(id, owner);
  await importBackupArchiveBytes(archive.bytes, target.env, owner, false);
  assert.deepEqual(await target.storage.getSend(text.id), text);
  assert.equal(await target.storage.getSend(file.id), null);
});

test('legacy replacement aborts if an existing Send cannot be preserved for the same account key', async (ctx) => {
  const f = await fixture(ctx);
  const send = sampleSend();
  await f.storage.saveSend(send);
  const zip = unzipSync(f.local);
  const db = JSON.parse(new TextDecoder().decode(zip['db.json']));
  db.users[0].key = 'different-key';
  zip['db.json'] = new TextEncoder().encode(JSON.stringify(db));
  await assert.rejects(importBackupArchiveBytes(zipSync(zip), f.env, owner, true), /existing Send/i);
  assert.deepEqual(await f.storage.getSend(send.id), send);
  await f.assertLive();
});

test('a failed Send file restore leaves the original vault and live files untouched', async (ctx) => {
  const f = await sendFileFixture(ctx);
  const live = sampleSend();
  await f.storage.saveSend(live);
  const restore = (data: Uint8Array | null) =>
    importRemoteBackupArchiveBytes(f.archive.bytes, f.env, owner, true, {
      loadAttachment: async (name) => name === key ? bytes : data,
    });
  for (const bad of [null, f.file.slice(1)]) {
    await assert.rejects(restore(bad), /Send file.*missing or incomplete/);
    assert.equal(f.files.has(f.sendKey), false);
    assert.deepEqual(await f.storage.getSend(live.id), live);
    assert.equal(await f.storage.getSend(f.send.id), null);
  }
  f.files.set(f.sendKey, bytes);
  await assert.rejects(restore(f.file), /differs/);
  assert.deepEqual(f.files.get(f.sendKey), bytes);
  await f.assertLive();
});

test('a concurrent Send change aborts the swap and cleans newly staged Send files', async (ctx) => {
  const f = await sendFileFixture(ctx);
  const live = sampleSend();
  f.writeBeforeSwap(() => f.storage.saveSend(live));
  await assert.rejects(importBackupArchiveBytes(zipSync(f.zip), f.env, owner, true), /vault changed/i);
  assert.deepEqual(await f.storage.getSend(live.id), live);
  assert.equal(f.files.has(f.sendKey), false);
  await f.assertLive();
});

test('a corrupt Send table or file reference is rejected before replacing the vault', async (ctx) => {
  const f = await sendFileFixture(ctx);
  const decoder = new TextDecoder();
  for (const edit of ['owner', 'duplicate', 'id', 'missing', 'file', 'path']) {
    const db = JSON.parse(decoder.decode(f.zip['db.json']));
    const manifest = JSON.parse(decoder.decode(f.zip['manifest.json']));
    switch (edit) {
      case 'owner': db.sends[0].user_id = 'nonexistent'; break;
      case 'duplicate': db.sends.push(db.sends[0]); manifest.tableCounts.sends++; break;
      case 'id': db.sends[0].id = '../bad'; break;
      case 'missing': delete db.sends; break;
      case 'file': manifest.sendFileBlobs[0].sizeBytes++; break;
      case 'path': manifest.sendFileBlobs[0].blobName = key; break;
    }
    const archive = zipSync({
      ...f.zip,
      'db.json': new TextEncoder().encode(JSON.stringify(db)),
      'manifest.json': new TextEncoder().encode(JSON.stringify(manifest)),
    });
    await assert.rejects(importBackupArchiveBytes(archive, f.env, owner, true), /Send/i);
    await f.assertLive();
    assert.equal(f.files.has(f.sendKey), false);
  }
});

test('a malformed Send file size cannot be exported as an empty file', async (ctx) => {
  const f = await fixture(ctx);
  for (const size of [false, '', null, -1, 1.5]) {
    await f.storage.saveSend({ ...sampleSend(1), data: JSON.stringify({ id: fileId, size }) });
    await assert.rejects(buildBackupArchive(f.env), /invalid backup Send file/i);
  }
});
