// No project bindings, persisted data or credentials are used by these tests.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getPlatformProxy } from 'wrangler';
import { StorageService } from '../src/services/storage.ts';
import { ensureStorageSchema } from '../src/services/storage-schema.ts';

export async function createOfflineWorker(ctx) {
  const dir = mkdtempSync(join(tmpdir(), 'nodewarden-offline-'));
  const configPath = join(dir, 'wrangler.json');
  writeFileSync(configPath, JSON.stringify({
    name: 'nodewarden-offline-test',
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
  await DB.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    'fixture', 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).bind(owner, revision, revision).run();
  return { DB, ATTACHMENTS, ATTACHMENTS_KV, storage, owner, revision, caches: proxy.caches };
}
