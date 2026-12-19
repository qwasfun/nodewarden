// Exercise workerd's SQL limits and blob streams locally, without remote bindings.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createOfflineWorker } from './test-workers.mjs';
import { buildBackupArchive } from '../src/services/backup-archive.ts';
import { importBackupArchiveBytes, importRemoteBackupArchiveBytes } from '../src/services/backup-import.ts';

test('local Workers runtime enforces restore guards and preserves immutable R2 and KV files', async (ctx) => {
  const { DB, ATTACHMENTS, ATTACHMENTS_KV, storage, owner, revision } = await createOfflineWorker(ctx);
  const id = '00000000-0000-4000-8000-000000000002';
  const fileId = '00000000-0000-4000-8000-000000000003';
  const base = {
    id, userId: owner, type: 1, name: 'backup', notes: null, folderId: null,
    favorite: false, login: { password: 'initial' }, createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  const backup = await buildBackupArchive({ DB });
  await storage.deleteCipher(id, owner);
  await assert.rejects(importBackupArchiveBytes(backup.bytes, { DB }, owner, false, async (event) => {
    if (event.step === 'local_finalize') await storage.saveCipher({ ...base, name: 'new' });
  }), /fresh instance/i);
  assert.equal((await storage.getCipher(id)).name, 'new');
  await assert.rejects(importBackupArchiveBytes(backup.bytes, { DB }, owner, true, async (event) => {
    if (event.step === 'local_finalize') {
      await assert.rejects(importBackupArchiveBytes(backup.bytes, { DB }, owner, true), /in progress/i);
      const updated = await storage.patchCipherMetadata(id, owner, { favorite: true });
      assert.equal(updated.login.password, 'initial');
    }
  }), /vault changed/i);
  assert.equal((await storage.getCipher(id)).favorite, true);
  await importBackupArchiveBytes(backup.bytes, { DB }, owner, true);
  assert.equal((await storage.getCipher(id)).name, 'backup');

  await storage.saveAttachment({ id: fileId, cipherId: id, fileName: 'file', size: 3, sizeName: '3 B', key: null });
  const bytes = new Uint8Array([1, 2, 3]);
  for (const env of [{ DB, ATTACHMENTS }, { DB, ATTACHMENTS_KV }]) {
    const archive = await buildBackupArchive(env);
    const restore = (data) => importRemoteBackupArchiveBytes(archive.bytes, env, owner, true, {
      loadAttachment: async () => data,
    });
    await restore(bytes);
    await assert.rejects(restore(new Uint8Array([7, 8, 9])), /attachment differs/i);
    assert.equal((await restore(bytes)).result.imported.attachmentFiles, 1);
  }
});

test('local D1 restores file Sends to R2 and KV and keeps them across database-only restores', async (ctx) => {
  const { DB, ATTACHMENTS, ATTACHMENTS_KV, storage, owner, revision } = await createOfflineWorker(ctx);
  const send = {
    id: crypto.randomUUID(), userId: owner, type: 1, name: 'file send', notes: null,
    data: JSON.stringify({ id: 'file', size: 3 }), key: 'key', authType: 2,
    passwordHash: null, passwordSalt: null, passwordIterations: null, emails: null,
    maxAccessCount: 10, accessCount: 3, disabled: false, hideEmail: null,
    createdAt: revision, updatedAt: revision, expirationDate: null, deletionDate: '2099-01-01T00:00:00.000Z',
  };
  const key = `sends/${send.id}/file`;
  const file = new Uint8Array([1, 2, 3]);
  await storage.saveSend(send);
  for (const env of [{ DB, ATTACHMENTS }, { DB, ATTACHMENTS_KV }]) {
    const backup = await buildBackupArchive(env);
    await storage.deleteSend(send.id, owner);
    const { result } = await importRemoteBackupArchiveBytes(backup.bytes, env, owner, false, {
      loadAttachment: async (path) => path === key ? file : null,
    });
    assert.equal(result.imported.sendFiles, 1);
    const partial = await buildBackupArchive(env, new Date(), { includeAttachments: false });
    await importBackupArchiveBytes(partial.bytes, env, owner, true);
    assert.deepEqual(await storage.getSend(send.id), send);
    const actual = env.ATTACHMENTS
      ? await (await env.ATTACHMENTS.get(key)).arrayBuffer()
      : await env.ATTACHMENTS_KV.get(key, 'arrayBuffer');
    assert.deepEqual(new Uint8Array(actual), file);
  }
});
