// Exercise workerd's SQL limits and blob streams locally, without remote bindings.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { getPlatformProxy } from 'wrangler';
import { buildBackupArchive } from '../src/services/backup-archive.ts';
import { importBackupArchiveBytes, importRemoteBackupArchiveBytes } from '../src/services/backup-import.ts';
import { StorageService } from '../src/services/storage.ts';
import { ensureStorageSchema } from '../src/services/storage-schema.ts';

test('local Workers runtime enforces restore guards and preserves immutable R2 and KV files', async (ctx) => {
  const dir = mkdtempSync(join(tmpdir(), 'nodewarden-restore-'));
  const configPath = join(dir, 'wrangler.json');
  writeFileSync(configPath, JSON.stringify({
    name: 'nodewarden-restore-test',
    compatibility_date: '2024-01-01',
    d1_databases: [{ binding: 'DB', database_name: 'offline' }],
    r2_buckets: [{ binding: 'ATTACHMENTS', bucket_name: 'offline' }],
    kv_namespaces: [{ binding: 'ATTACHMENTS_KV', id: 'offline' }],
  }));
  ctx.after(() => rmSync(dir, { recursive: true, force: true }));
  const proxy = await getPlatformProxy({ configPath, persist: false, remoteBindings: false, envFiles: [] });
  ctx.after(() => proxy.dispose());
  const { DB, ATTACHMENTS, ATTACHMENTS_KV } = proxy.env;
  const storage = new StorageService(DB);
  await ensureStorageSchema(DB);
  const revision = '2026-01-01T00:00:00.001Z';
  const owner = '00000000-0000-4000-8000-000000000001';
  const id = '00000000-0000-4000-8000-000000000002';
  const fileId = '00000000-0000-4000-8000-000000000003';
  await DB.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    'fixture', 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).bind(owner, revision, revision).run();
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
