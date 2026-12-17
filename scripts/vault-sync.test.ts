import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import type { Env } from '../src/types';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createTestDatabase } from './test-d1';
import { encryptBw } from '../webapp/src/lib/crypto';

const owner = '00000000-0000-4000-8000-000000000001';
const revision = '2026-10-04T00:00:00.999Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);

async function fixture(ctx: TestContext) {
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    'fixture', 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).run(owner, revision, revision);
  const storage = new StorageService(DB);
  const cache = new Map<string, Response>();
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: {
    match: async (request: Request) => cache.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => { cache.set(request.url, response); },
  } } });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const env = { DB, NOTIFICATIONS_HUB: {
    idFromName: (name: string) => name,
    get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
  } } as unknown as Env;
  const user = (await storage.getUserById(owner))!;
  const fetch = async (path: string, init?: RequestInit) => {
    const request = new Request('https://vault.example.test' + path, init);
    const res = await handleAuthenticatedRoute(request, env, owner, user, new URL(request.url).pathname, request.method);
    assert.ok(res);
    return res;
  };
  async function create(name: string) {
    const res = await fetch('/api/ciphers', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 1, name: await encrypt(name), login: { password: await encrypt('secret') } }),
    });
    assert.equal(res.status, 200);
    return (await res.json() as { id: string }).id;
  }
  return { fetch, create, storage, key: crypto.randomUUID() };
}

test('concurrent revision changes stay distinct even when the server clock moves backwards', async (ctx) => {
  const f = await fixture(ctx);
  const clocks = await Promise.all(Array.from({ length: 6 }, () => f.storage.getRevisionDate(owner)));
  assert.equal(new Set(clocks).size, 1);
  const previous = Date.parse(clocks[0]);
  ctx.mock.timers.enable({ apis: ['Date'], now: previous - 30_000 });
  const updates = await Promise.all(Array.from({ length: 32 }, () => f.storage.updateRevisionDate(owner)));
  assert.deepEqual(updates.map(Date.parse).sort((a, b) => a - b), updates.map((_, i) => previous + i + 1));
  assert.equal(Date.parse(await f.storage.getRevisionDate(owner)), previous + updates.length);
});

test('no-cache rebuilds a stale Worker response and returns the revision used for the snapshot', async (ctx) => {
  const f = await fixture(ctx);
  const id = await f.create('One');
  const get = (init?: RequestInit) => f.fetch('/api/sync', init);
  const first = await get();
  const version = await f.storage.getRevisionDate(owner);
  assert.equal(first.headers.get('X-NodeWarden-Revision-Date'), version);
  const old = (await f.storage.getCipher(id))!;
  await f.storage.saveCipher({ ...old, id: crypto.randomUUID(), name: await encrypt('Two') });
  const count = async (response: Response) => (await response.json() as { ciphers: unknown[] }).ciphers.length;
  assert.equal(await count(await get()), 1);
  assert.equal(await count(await get({ headers: { 'Cache-Control': 'no-cache' } })), 2);
  assert.equal(await count(await get()), 2);
});
