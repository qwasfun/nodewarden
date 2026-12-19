import assert from 'node:assert/strict';
import test from 'node:test';
import { createOfflineWorker } from './test-workers.mjs';
import { handleCiphersImport } from '../src/handlers/import.ts';
import { handleSync } from '../src/handlers/sync.ts';
import { LIMITS } from '../src/config/limits.ts';
import { encryptBw } from '../webapp/src/lib/crypto.ts';

test('D1 returns distinct account revisions under contention and sync reports the final version', async (ctx) => {
  const { DB, storage, owner, caches } = await createOfflineWorker(ctx);
  const initial = await Promise.all(Array.from({ length: 8 }, () => storage.getRevisionDate(owner)));
  assert.equal(new Set(initial).size, 1);
  const start = '2098-12-31T23:59:59.999Z';
  await DB.prepare('UPDATE user_revisions SET revision_date = ? WHERE user_id = ?').bind(start, owner).run();
  const versions = await Promise.all(Array.from({ length: 32 }, () => storage.updateRevisionDate(owner)));
  assert.equal(new Set(versions).size, versions.length);
  const final = await storage.getRevisionDate(owner);
  assert.equal(Date.parse(final), Date.parse(start) + versions.length);
  assert.equal(final, versions.sort().at(-1));

  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: caches });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const request = new Request('https://vault.example.test/api/sync', { headers: { 'Cache-Control': 'no-cache' } });
  const result = await handleSync(request, { DB }, owner);
  assert.equal(result.status, 200);
  assert.equal(result.headers.get('X-NodeWarden-Revision-Date'), final);
  assert.deepEqual((await result.json()).ciphers, []);
});

test('local D1 imports the maximum number of vault items and advances the account revision atomically', async (ctx) => {
  const { DB, storage, owner } = await createOfflineWorker(ctx);
  const previous = await storage.getRevisionDate(owner);
  const name = await encryptBw(new TextEncoder().encode('Fixture'), new Uint8Array(32).fill(1), new Uint8Array(32).fill(2));
  const count = LIMITS.performance.importItemLimit - 1;
  const payload = {
    folders: [{ name }],
    ciphers: Array.from({ length: count }, (_, index) => ({
      type: 1, id: String(index), name, login: { password: name }, favorite: index === count - 1,
    })),
    folderRelationships: [{ key: count - 1, value: 0 }],
  };
  const request = new Request('https://vault.example.test/api/ciphers/import?returnCipherMap=1', {
    method: 'POST', body: JSON.stringify(payload),
  });
  const env = { DB, NOTIFICATIONS_HUB: {
    idFromName: (id) => id,
    get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
  } };
  const response = await handleCiphersImport(request, env, owner);
  assert.equal(response.status, 200);
  const { cipherMap } = await response.json();
  assert.equal(cipherMap.length, count);
  assert.equal(await DB.prepare('SELECT count(*) FROM ciphers WHERE user_id = ?').bind(owner).first('count(*)'), count);
  const last = await storage.getCipherForUser(cipherMap.at(-1).id, owner);
  const folders = await storage.getAllFolders(owner);
  assert.equal(folders.length, 1);
  assert.equal(last.folderId, folders[0].id);
  assert.equal(last.favorite, true);
  assert.equal(last.login.password, name);
  assert.ok(await storage.getRevisionDate(owner) > previous);
});
