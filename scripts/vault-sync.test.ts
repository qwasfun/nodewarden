import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import type { Env } from '../src/types';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePublicDownloadAttachment } from '../src/handlers/attachments';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createTestDatabase } from './test-d1';
import { bytesToBase64, decryptStr, encryptBw } from '../webapp/src/lib/crypto';
import { h, render } from 'preact';
import useVaultSendActions from '../webapp/src/hooks/useVaultSendActions';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { buildBitwardenZipBytes, buildPasswordProtectedBitwardenJsonString, buildPlainBitwardenJsonDocument } from '../webapp/src/lib/export-formats';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import { decryptPasswordProtectedExport, parseNodeWardenAttachmentArray, readBitwardenZipPayload } from '../webapp/src/components/ImportPage';
import { createEmptyDraft, draftFromCipher } from '../webapp/src/components/vault/vault-page-helpers';
import { createAuthedFetch } from '../webapp/src/lib/api/auth';
import { getCachedVaultCoreSnapshot, loadVaultCoreSyncSnapshot, saveVaultCoreSyncSnapshot } from '../webapp/src/lib/api/vault-sync';

const owner = '00000000-0000-4000-8000-000000000001';
const revision = '2026-10-04T00:00:00.999Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);
const session = { email: 'test@example.test', symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac), accessToken: 'fixture' };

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
  return { fetch, create, storage, sqlite, env, key: crypto.randomUUID() };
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

test('same-millisecond writes across a second boundary invalidate both sync caches', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.timers.enable({ apis: ['Date'], now: Date.parse(revision) });
  const one = await f.create('One');
  const firstRevision = await f.storage.getRevisionDate(owner);
  assert.deepEqual((await loadVaultCoreSyncSnapshot(f.fetch, f.key)).ciphers.map((item) => item.id), [one]);
  const two = await f.create('Two');
  const secondRevision = await f.storage.getRevisionDate(owner);
  const refreshed = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  assert.deepEqual(new Set(refreshed.ciphers.map(({ id }) => id)), new Set([one, two]));
  assert.equal(Date.parse(secondRevision), Date.parse(firstRevision) + 1);
});

test('manual sync bypasses matching browser and Worker caches and never reports offline data as fresh', async (ctx) => {
  const f = await fixture(ctx);
  const one = await f.create('One');
  const initial = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  assert.equal(initial.ciphers.length, 1);
  // Emulate a stale cached response left by an older server reusing an account revision.
  const old = (await f.storage.getCipher(one))!;
  const secondId = crypto.randomUUID();
  await f.storage.saveCipher({ ...old, name: await encrypt('Two'), id: secondId });
  const refreshed = await loadVaultCoreSyncSnapshot(f.fetch, f.key, { force: true });
  assert.equal(refreshed.ciphers.length, 2);
  const offline = async () => { throw new Error('offline'); };
  await assert.rejects(loadVaultCoreSyncSnapshot(offline, f.key, { force: true }), /offline/);
  const cached = await loadVaultCoreSyncSnapshot(offline, f.key);
  assert.deepEqual(cached, refreshed);
});

async function webVault(ctx: TestContext, intercept?: (path: string, init?: RequestInit) => Response | Promise<Response> | undefined) {
  const f = await fixture(ctx);
  const id = await f.create('Initial');
  const folderId = crypto.randomUUID();
  await f.storage.saveFolder({ id: folderId, userId: owner, name: await encrypt('Folder'), createdAt: revision, updatedAt: revision });
  let offline = false;
  const fetch = async (path: string, init?: RequestInit) => {
    if (offline && path === '/api/sync') throw new Error('offline');
    return intercept?.(path, init) ?? f.fetch(path, init);
  };
  let snapshot = await loadVaultCoreSyncSnapshot(fetch, f.key);
  const notices: string[] = [];
  const refetch = async () => {
    snapshot = await loadVaultCoreSyncSnapshot(fetch, f.key);
    return { data: snapshot.ciphers };
  };
  let actions!: ReturnType<typeof useVaultSendActions>;
  function Probe() {
    actions = useVaultSendActions({
      authedFetch: fetch, importAuthedFetch: fetch, session, profile: null, defaultKdfIterations: 600000,
      encryptedCiphers: snapshot.ciphers, encryptedFolders: snapshot.folders,
      refetchCiphers: refetch, refetchFolders: async () => { await refetch(); return { data: snapshot.folders }; },
      syncVaultFromServer: async () => { snapshot = await loadVaultCoreSyncSnapshot(fetch, f.key, { force: true }); },
      onNotify: (type: string) => { notices.push(type); },
      patchEncryptedCiphers: (update) => {
        snapshot = { ...snapshot, ciphers: update(snapshot.ciphers) };
        void saveVaultCoreSyncSnapshot(f.key, snapshot);
      },
      patchDecryptedCiphers: () => {},
      patchEncryptedFolders: () => {},
      patchEncryptedSends: () => {},
      patchDecryptedFolders: () => {},
      patchDecryptedSends: () => {},
    });
    return null;
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, 'document');
  Object.defineProperty(globalThis, 'document', { configurable: true, value: {} });
  const host = { nodeType: 1, childNodes: [] } as unknown as Element;
  render(h(Probe, {}), host);
  ctx.after(() => {
    render(null, host);
    if (original) Object.defineProperty(globalThis, 'document', original);
    else Reflect.deleteProperty(globalThis, 'document');
  });
  return { ...f, actions, notices, id, folderId, snapshot: () => snapshot, setOffline(value: boolean) { offline = value; } };
}

async function attachmentVault(ctx: TestContext) {
  const targets: string[] = [];
  const faults = { metadata: 0, upload: 0, loseResponse: false, loseMetadata: false, refresh: false, conflict: false };
  const authedFetch = createAuthedFetch(() => session, () => {});
  const f = await webVault(ctx, (path, init) => {
    if (path.endsWith('/attachment/v2')) return authedFetch(path, init);
    if (faults.refresh && /^\/api\/ciphers\/[^/]+$/.test(path)) return new Response(null, { status: 503 });
  });
  const blobs = new Map<string, ArrayBuffer>();
  Object.assign(f.env, {
    JWT_SECRET: crypto.randomUUID(),
    ATTACHMENTS: {
      get: async (key: string) => {
        const bytes = blobs.get(key);
        return bytes ? { size: bytes.byteLength, body: new Response(bytes).body } : null;
      },
      put: async (key: string, body: ReadableStream) => { blobs.set(key, await new Response(body).arrayBuffer()); },
      delete: async (key: string) => { blobs.delete(key); },
    },
  });
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const { pathname } = new URL(url, 'https://vault.example.test');
    const target = pathname.match(/^\/api\/ciphers\/([^/]+)\/attachment\/v2$/);
    if (target) {
      targets.push(target[1]);
      if (faults.metadata === targets.length) return new Response(null, { status: 503 });
      const result = await f.fetch(pathname, init);
      if (faults.loseMetadata) {
        faults.loseMetadata = false;
        throw new Error('Lost attachment metadata response');
      }
      return result;
    }
    const download = pathname.match(/^\/api\/attachments\/([^/]+)\/([^/]+)$/);
    if (download) return handlePublicDownloadAttachment(new Request(url), f.env, download[1], download[2]);
    if (faults.conflict) return new Response(null, { status: 409 });
    if (faults.upload === targets.length) {
      faults.upload = 0;
      throw new Error('Network error');
    }
    const result = await f.fetch(pathname, init);
    if (faults.loseResponse) {
      faults.loseResponse = false;
      throw new Error('Lost upload response');
    }
    return result;
  });
  return { ...f, targets, faults, blobs };
}

function immediateRetryTimers(ctx: TestContext) {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { setTimeout: (fn: () => void) => fn() } });
  ctx.after(() => {
    if (original) Object.defineProperty(globalThis, 'window', original);
    else Reflect.deleteProperty(globalThis, 'window');
  });
}

test('a lost attachment metadata response is reconciled without replaying the POST', async (ctx) => {
  const f = await attachmentVault(ctx);
  immediateRetryTimers(ctx);
  f.faults.loseMetadata = true;
  const pending = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, [new File(['a'], 'first')]);
  assert.ok(pending);
  assert.deepEqual(f.targets, [pending.cipherId]);
  assert.equal(f.blobs.size, 0);
  assert.equal(await f.actions.retryVaultAttachments(pending), undefined);
  assert.equal(f.blobs.size, 1);
  assert.deepEqual(f.targets, [pending.cipherId]);
  assert.equal((await f.storage.getAttachmentsByCipher(pending.cipherId)).length, 1);
});

test('the authenticated fetch still retries transient read failures and refreshes stale tokens', async (ctx) => {
  immediateRetryTimers(ctx);
  let nextSession = { ...session, refreshToken: 'fixture' };
  const auth = createAuthedFetch(() => nextSession, () => {});
  const attempts: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    attempts.push(new Headers(init.headers).get('Authorization')!);
    if (attempts.length === 1) return new Response(null, { status: 503 });
    if (attempts.length === 3) {
      nextSession = { ...nextSession, accessToken: 'refreshed' };
      return new Response(null, { status: 401 });
    }
    return new Response(null, { status: 200 });
  });
  assert.equal((await auth('/api/sync')).status, 200);
  assert.equal((await auth('/api/ciphers/abc/attachment/v2', { method: 'POST' })).status, 200);
  assert.deepEqual(attempts, ['Bearer fixture', 'Bearer fixture', 'Bearer fixture', 'Bearer refreshed']);
});

test('ZIP imports never upload an orphan or ambiguous attachment to an unrelated item', async (ctx) => {
  const f = await attachmentVault(ctx);
  const items = ['A', 'B', 'duplicate', 'duplicate'].map((id) => ({ type: 1, id, name: id }));
  const zip = buildBitwardenZipBytes(JSON.stringify({ items }), ['missing', 'duplicate', 'B'].map((cipherId) => ({
    cipherId, fileName: cipherId, bytes: new Uint8Array([1]),
  })));
  const { jsonText, attachments } = await readBitwardenZipPayload(new File([Uint8Array.from(zip)], 'data.zip'), '');
  const summary = await f.actions.importVault(normalizeBitwardenImport(JSON.parse(jsonText)), { folderMode: 'none', targetFolderId: null }, attachments);
  assert.deepEqual(summary.failedAttachments.map((x) => x.fileName).sort(), ['duplicate', 'missing']);
  assert.equal(summary.importedAttachmentCount, 1);
  assert.equal(f.targets.length, 1);
  const target = await f.storage.getCipher(f.targets[0]);
  assert.equal(await decryptStr(target!.name, enc, mac), 'B');
});

test('encrypted imports accept explicit index zero but reject conflicting or missing attachment references', async (ctx) => {
  const f = await attachmentVault(ctx);
  const summary = await f.actions.importEncryptedRaw({
    ciphers: [{ id: 'A', type: 1, name: await encrypt('A') }, { id: 'B', type: 1, name: await encrypt('B') }],
    folders: [], folderRelationships: [],
  }, { folderMode: 'none', targetFolderId: null }, parseNodeWardenAttachmentArray([
    { fileName: 'no-map', cipherIndex: null },
    { fileName: 'empty', cipherIndex: '' },
    { fileName: 'false', cipherIndex: false },
    { fileName: 'unmatched-id', cipherId: 'missing', cipherIndex: 0 },
    { fileName: 'conflict', cipherId: 'B', cipherIndex: 0 },
    { fileName: 'index-only', cipherIndex: 0 },
    { fileName: 'both-match', cipherId: 'B', cipherIndex: '1' },
  ].map((file) => ({ ...file, data: 'AQ==' }))));
  assert.deepEqual(summary.failedAttachments.map((x) => x.fileName), ['no-map', 'empty', 'false', 'unmatched-id', 'conflict']);
  assert.equal(summary.importedAttachmentCount, 2);
  assert.deepEqual(await Promise.all(f.targets.map(async (id) => decryptStr((await f.storage.getCipher(id))!.name, enc, mac))), ['A', 'B']);
});

test('retry after partial creation uploads only failed files to the saved item, even after another failure', async (ctx) => {
  const f = await attachmentVault(ctx);
  immediateRetryTimers(ctx);
  f.faults.metadata = 2;
  const files = ['one', 'two', 'three'].map((name) => new File([name], name));
  const pending = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, files);
  assert.ok(pending);
  assert.deepEqual(pending.failed.map(({ file }) => file.name), ['two']);
  assert.equal(f.blobs.size, 2);
  assert.equal(f.snapshot().ciphers.find((c) => c.id === pending.cipherId)?.attachments?.length, 2);
  f.faults.upload = 4;
  const again = await f.actions.retryVaultAttachments(pending);
  assert.ok(again);
  assert.deepEqual(again.failed.map(({ file }) => file.name), ['two']);
  assert.equal(await f.actions.retryVaultAttachments(again), undefined);
  assert.deepEqual(f.targets, Array(4).fill(pending.cipherId));
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS count FROM ciphers').get()!.count, 2);
  assert.equal(f.blobs.size, 3);
  const attachments = await f.storage.getAttachmentsByCipher(pending.cipherId);
  assert.deepEqual((await Promise.all(attachments.map((a) => decryptStr(a.fileName, enc, mac)))).sort(), ['one', 'three', 'two']);
});

test('a lost upload response never deletes or duplicates the committed attachment', async (ctx) => {
  const f = await attachmentVault(ctx);
  f.faults.loseResponse = true;
  const pending = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, [new File(['a'], 'first')]);
  assert.ok(pending);
  const stored = [...f.blobs.keys()];
  assert.equal(stored.length, 1);
  const mismatch = await f.actions.retryVaultAttachments({
    ...pending, failed: [{ ...pending.failed[0], file: new File(['b'], 'first') }],
  });
  assert.ok(mismatch, 'the existing file must match the actual bytes, not only the name and size');
  assert.equal(await f.actions.retryVaultAttachments(pending), undefined);
  assert.deepEqual([...f.blobs.keys()], stored);
  assert.deepEqual(f.targets, [pending.cipherId]);
  assert.equal((await f.storage.getAttachmentsByCipher(pending.cipherId)).length, 1);
});

test('a conflicting upload remains pending until the attachment bytes are confirmed', async (ctx) => {
  const f = await attachmentVault(ctx);
  f.faults.conflict = true;
  const pending = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, [new File(['a'], 'first')]);
  assert.ok(pending);
  const retry = await f.actions.retryVaultAttachments(pending);
  assert.ok(retry);
  assert.equal(f.blobs.size, 0);
  f.faults.conflict = false;
  assert.equal(await f.actions.retryVaultAttachments(retry), undefined);
  assert.equal(f.blobs.size, 1);
  assert.deepEqual(f.targets, [pending.cipherId]);
});

test('retry leaves the queue intact when the saved item is unavailable or trashed', async (ctx) => {
  const f = await attachmentVault(ctx);
  f.faults.metadata = 1;
  const pending = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, [new File(['a'], 'first')]);
  assert.ok(pending);
  f.faults.refresh = true;
  assert.equal(await f.actions.retryVaultAttachments(pending), pending);
  f.faults.refresh = false;
  await f.fetch(`/api/ciphers/${pending.cipherId}/delete`, { method: 'PUT' });
  assert.equal(await f.actions.retryVaultAttachments(pending), pending);
  assert.deepEqual(f.targets, [pending.cipherId]);
  assert.equal(f.blobs.size, 0);
});

test('a failed refresh after the last upload retains the saved item without retrying the create', async (ctx) => {
  const f = await attachmentVault(ctx);
  f.faults.refresh = true;
  const result = await f.actions.createVaultItem({ ...createEmptyDraft(1), name: 'Saved' }, [new File(['a'], 'first')]);
  assert.equal(result, undefined);
  assert.equal(f.blobs.size, 1);
  assert.ok(f.snapshot().ciphers.some((c) => c.id === f.targets[0]));
  assert.deepEqual(f.notices, ['warning']);
});

test('bulk move reconciles the new item revision and missed remote items before the next edit', async (ctx) => {
  const f = await webVault(ctx);
  const otherId = await f.create('From another device');
  await f.actions.bulkMoveVaultItems([f.id], f.folderId);
  const server = await f.storage.getCipher(f.id);
  const item = f.snapshot().ciphers.find((cipher) => cipher.id === f.id)!;
  assert.equal(item.folderId, f.folderId);
  assert.equal(item.revisionDate, server?.updatedAt);
  assert.ok(f.snapshot().ciphers.some((cipher) => cipher.id === otherId));
  const decrypted = await decryptSingleCipher(item, enc, mac);
  await f.actions.updateVaultItem(decrypted, { ...draftFromCipher(decrypted), name: 'Renamed' });
  assert.deepEqual(f.notices, ['success', 'success']);
});

test('manual refresh reports an error offline and succeeds on retry', async (ctx) => {
  const f = await webVault(ctx);
  const remote = await f.create('Remote');
  f.setOffline(true);
  await assert.rejects(f.actions.refreshVault());
  assert.deepEqual(f.notices, ['error']);
  assert.equal(f.snapshot().ciphers[0].id, f.id);
  f.setOffline(false);
  await f.actions.refreshVault();
  assert.deepEqual(f.notices, ['error', 'success']);
  assert.ok(f.snapshot().ciphers.some(({ id }) => id === remote));
});

test('a committed move with a failed refresh remains visible and warns until the next sync', async (ctx) => {
  const f = await webVault(ctx);
  f.setOffline(true);
  await f.actions.bulkMoveVaultItems([f.id], f.folderId);
  assert.deepEqual(f.notices, ['warning']);
  assert.equal(f.snapshot().ciphers[0].folderId, f.folderId);
  assert.equal((await f.storage.getCipher(f.id))?.folderId, f.folderId);
  f.setOffline(false);
  await f.actions.refreshVault();
  assert.equal(f.snapshot().ciphers[0].revisionDate, (await f.storage.getCipher(f.id))?.updatedAt);
});

test('a local patch cannot validate a partial snapshot or be rolled back by a delayed earlier sync', async (ctx) => {
  const f = await fixture(ctx);
  await f.create('First');
  const snapshot = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  const remote = await f.create('Remote');
  const started = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const delayed = loadVaultCoreSyncSnapshot(async (path, init) => {
    const result = await f.fetch(path, init);
    if (path === '/api/sync') {
      started.resolve();
      await resume.promise;
    }
    return result;
  }, f.key);
  await started.promise;
  const updated = { ...snapshot, ciphers: [{ ...snapshot.ciphers[0], favorite: true }] };
  await saveVaultCoreSyncSnapshot(f.key, updated);
  resume.resolve();
  assert.deepEqual(await delayed, updated);
  const latest = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  assert.ok(latest.ciphers.some((cipher) => cipher.id === remote));
});

test('an incomplete sync response never replaces the cached vault or counts as success', async (ctx) => {
  const f = await fixture(ctx);
  await f.create('Existing');
  const initial = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  const incomplete = async () => Response.json({ ciphers: [] });
  await assert.rejects(loadVaultCoreSyncSnapshot(incomplete, f.key, { force: true }), /invalid/i);
  assert.deepEqual(await loadVaultCoreSyncSnapshot(incomplete, f.key), initial);
});

test('a rejected archive never records optimistic status or a made-up revision in the offline cache', async (ctx) => {
  const f = await webVault(ctx);
  const before = f.snapshot();
  const item = await decryptSingleCipher(before.ciphers[0], enc, mac);
  // An intervening trash operation on another device causes the server to refuse archive.
  await f.fetch(`/api/ciphers/${f.id}/delete`, { method: 'PUT' });
  await assert.rejects(f.actions.archiveVaultItem(item));
  const cached = await loadVaultCoreSyncSnapshot(async () => { throw new Error('offline'); }, f.key);
  assert.equal(cached.ciphers[0].archivedDate, null);
  assert.equal(cached.ciphers[0].revisionDate, before.ciphers[0].revisionDate);
});

test('an old IndexedDB snapshot remains available offline but cannot validate a partial vault after upgrade', async (ctx) => {
  const f = await fixture(ctx);
  const id = await f.create('Missed while offline');
  let record = {
    cacheKey: f.key, savedAt: Date.now(), revisionStamp: Date.parse(await f.storage.getRevisionDate(owner)),
    snapshot: { ciphers: [], folders: [], sends: [] },
  };
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const request = (result: unknown) => {
    const pending = { result, onsuccess: () => {} };
    queueMicrotask(() => pending.onsuccess());
    return pending;
  };
  const store = {
    get: () => request(record),
    put: (next: typeof record) => { record = next; return request(f.key); },
  };
  const db = { transaction: () => ({ objectStore: () => store }) };
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: { open: () => request(db) } });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'indexedDB', previous);
    else Reflect.deleteProperty(globalThis, 'indexedDB');
  });
  assert.deepEqual(await getCachedVaultCoreSnapshot(f.key), record.snapshot);
  const fresh = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  assert.deepEqual(fresh.ciphers.map((cipher) => cipher.id), [id]);
  assert.deepEqual(record.snapshot, fresh);
  const paths: string[] = [];
  await loadVaultCoreSyncSnapshot(async (path, init) => {
    paths.push(path);
    return f.fetch(path, init);
  }, f.key);
  assert.deepEqual(paths, ['/api/accounts/revision-date']);
});

test('a manual refresh does not join an older background request or roll back to its response', async (ctx) => {
  const f = await fixture(ctx);
  await f.create('Initial');
  const started = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const pending = loadVaultCoreSyncSnapshot(async (path, init) => {
    const res = await f.fetch(path, init);
    if (path === '/api/sync') {
      started.resolve();
      await resume.promise;
    }
    return res;
  }, f.key);
  await started.promise;
  await f.create('Later');
  const manual = await loadVaultCoreSyncSnapshot(f.fetch, f.key, { force: true });
  assert.equal(manual.ciphers.length, 2);
  resume.resolve();
  assert.deepEqual(await pending, manual);
  assert.deepEqual(await getCachedVaultCoreSnapshot(f.key), manual);
});

test('an invalid import retried twice leaves neither new folders nor partially imported items', async (ctx) => {
  const f = await fixture(ctx);
  const previous = await f.storage.getRevisionDate(owner);
  const name = await encrypt('Sample');
  const body = {
    folders: [{ name: await encrypt('Imported folder') }], folderRelationships: [{ key: 0, value: 0 }],
    ciphers: [{ type: 1, name }, { type: 1, name, login: { password: 'invalid' } }],
  };
  for (let i = 0; i < 2; i++) {
    const result = await f.fetch('/api/ciphers/import', { method: 'POST', body: JSON.stringify(body) });
    assert.equal(result.status, 400);
  }
  assert.equal((await f.storage.getAllFolders(owner)).length, 0);
  assert.equal((await f.storage.getAllCiphers(owner)).length, 0);
  assert.equal(await f.storage.getRevisionDate(owner), previous);
});

test('a failure in the last import chunk rolls back all items and folders before a retry', async (ctx) => {
  const f = await fixture(ctx);
  const previous = await f.storage.getRevisionDate(owner);
  const name = await encrypt('Imported');
  const request = () => f.fetch('/api/ciphers/import?returnCipherMap=1', {
    method: 'POST', body: JSON.stringify({
      folders: [{ name }],
      ciphers: Array.from({ length: 201 }, (_, index) => ({
        type: 1, name, id: String(index), favorite: index === 200, login: { password: name },
      })),
      folderRelationships: [{ key: 200, value: 0 }],
    }),
  });
  f.sqlite.exec(`CREATE TRIGGER import_interrupted BEFORE INSERT ON ciphers WHEN NEW.favorite = 1
    BEGIN SELECT RAISE(ABORT, 'import interrupted'); END`);
  await assert.rejects(request(), /import interrupted/);
  assert.equal((await f.storage.getAllFolders(owner)).length, 0);
  assert.equal((await f.storage.getAllCiphers(owner)).length, 0);
  assert.equal(await f.storage.getRevisionDate(owner), previous);
  f.sqlite.exec('DROP TRIGGER import_interrupted');
  const response = await request();
  assert.equal(response.status, 200);
  const { cipherMap } = await response.json() as { cipherMap: { id: string; sourceId: string }[] };
  assert.equal(cipherMap.length, 201);
  assert.equal(cipherMap[200].sourceId, '200');
  const folders = await f.storage.getAllFolders(owner);
  const items = await f.storage.getAllCiphers(owner);
  assert.equal(folders.length, 1);
  assert.equal(items.length, 201);
  const last = items.find((cipher) => cipher.id === cipherMap[200].id)!;
  assert.equal(last.favorite, true);
  assert.equal(last.folderId, folders[0].id);
  assert.equal(last.login?.password, name);
  assert.ok(await f.storage.getRevisionDate(owner) > previous);
});

test('a plaintext import retains a populated unnamed field without sending its value in cleartext', async (ctx) => {
  const f = await webVault(ctx);
  await f.actions.importVault({
    folders: [], folderRelationships: [],
    ciphers: [{ type: 1, name: 'Imported', fields: [{ name: '', type: 1, value: 'test value' }] }],
  }, { folderMode: 'none', targetFolderId: null });
  const incoming = f.snapshot().ciphers.find((item) => item.id !== f.id)!;
  const item = await decryptSingleCipher(incoming, enc, mac);
  assert.equal(item.fields?.[0].decValue, 'test value');
  assert.equal(item.fields?.[0].type, 1);
  assert.equal(JSON.stringify(incoming).includes('test value'), false);
});

for (const format of ['plain', 'password-protected']) {
  test(`Bitwarden ${format} JSON preserves all three item history dates after sync`, async (ctx) => {
    const f = await webVault(ctx);
    const source = {
      type: 1, name: 'Imported login',
      creationDate: '2020-01-02T03:04:05.123Z',
      revisionDate: '2022-03-04T05:06:07.456Z',
      login: { password: 'example', passwordRevisionDate: '2021-02-03T04:05:06.789Z' },
    };
    let document: unknown = { encrypted: false, folders: [], items: [source] };
    if (format === 'password-protected') {
      const password = 'file password';
      const file = await buildPasswordProtectedBitwardenJsonString({
        plaintextJson: JSON.stringify(document), password,
        kdf: { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null },
      });
      document = await decryptPasswordProtectedExport(JSON.parse(file), password);
    }
    await f.actions.importVault(normalizeBitwardenImport(document), { folderMode: 'original', targetFolderId: null });
    const imported = f.snapshot().ciphers.find((cipher) => cipher.id !== f.id);
    assert.ok(imported);
    assert.equal(imported.creationDate, source.creationDate);
    assert.equal(imported.revisionDate, source.revisionDate);
    assert.equal(imported.login?.passwordRevisionDate, source.login.passwordRevisionDate);
  });
}

test('Bitwarden import distinguishes an unknown password change date from missing or invalid dates', async (ctx) => {
  ctx.mock.timers.enable({ apis: ['Date'], now: Date.parse(revision) });
  const f = await webVault(ctx);
  const payload = normalizeBitwardenImport({ items: [
    { type: 1, name: 'Unknown', login: { password: 'example', passwordRevisionDate: null } },
    { type: 1, name: 'Missing', login: { password: 'example' } },
    {
      type: 1, name: 'Invalid', creationDate: 'not a date', revisionDate: '2021-02-29T00:00:00Z',
      login: { password: 'example', passwordRevisionDate: 'not a date' },
    },
  ] });
  await f.actions.importVault(payload, { folderMode: 'original', targetFolderId: null });
  const imported = f.snapshot().ciphers.filter((cipher) => cipher.id !== f.id);
  assert.equal(imported.length, 3);
  for (const cipher of imported) {
    const item = await decryptSingleCipher(cipher, enc, mac);
    assert.equal(item.creationDate, revision);
    assert.equal(item.revisionDate, revision);
    assert.equal(item.login?.passwordRevisionDate, item.decName === 'Unknown' ? null : revision);
  }
});

test('the import API normalizes offset dates and ignores invalid timestamps on individual fields', async (ctx) => {
  ctx.mock.timers.enable({ apis: ['Date'], now: Date.parse(revision) });
  const f = await fixture(ctx);
  const response = await f.fetch('/api/ciphers/import', {
    method: 'POST', body: JSON.stringify({ ciphers: [{
      type: 1, name: await encrypt('From another client'),
      CreationDate: '2020-02-29T00:30:00.1234567+08:00', RevisionDate: '2023-02-29T00:00:00Z',
      Login: { Password: await encrypt('example'), PasswordRevisionDate: '2021-04-03T09:00:00-04:00' },
    }] }),
  });
  assert.equal(response.status, 200);
  const { ciphers } = await loadVaultCoreSyncSnapshot(f.fetch, f.key);
  assert.equal(ciphers[0].creationDate, '2020-02-28T16:30:00.123Z');
  assert.equal(ciphers[0].revisionDate, revision);
  assert.equal(ciphers[0].login?.passwordRevisionDate, '2021-04-03T13:00:00.000Z');
});

async function exportAndReimport(f: Awaited<ReturnType<typeof webVault>>) {
  const snapshot = await loadVaultCoreSyncSnapshot(f.fetch, f.key, { force: true });
  const document = await buildPlainBitwardenJsonDocument({
    folders: snapshot.folders, ciphers: snapshot.ciphers, userEncB64: session.symEncKey, userMacB64: session.symMacKey,
  });
  const payload = normalizeBitwardenImport(document);
  await f.actions.importVault(payload, { folderMode: 'original', targetFolderId: null });
  const imported = f.snapshot().ciphers.find((cipher) => cipher.id !== f.id)!;
  assert.ok(imported);
  return decryptSingleCipher(imported, enc, mac);
}

test('editing a reimported login advances only the dates affected by the edit', async (ctx) => {
  const created = '2020-01-01T00:00:00.000Z';
  ctx.mock.timers.enable({ apis: ['Date'], now: Date.parse(created) });
  const f = await webVault(ctx);
  const original = await decryptSingleCipher(f.snapshot().ciphers[0], enc, mac);
  const passwordRevisionDate = '2021-02-03T04:05:06.789Z';
  ctx.mock.timers.setTime(Date.parse(passwordRevisionDate));
  await f.actions.updateVaultItem(original, { ...draftFromCipher(original), loginPassword: 'replacement' });

  ctx.mock.timers.setTime(Date.parse('2022-01-01T00:00:00Z'));
  const imported = await exportAndReimport(f);
  assert.equal(imported.creationDate, created);
  assert.equal(imported.revisionDate, passwordRevisionDate);
  assert.equal(imported.login?.passwordRevisionDate, passwordRevisionDate);

  ctx.mock.timers.setTime(Date.parse(revision));
  await f.actions.updateVaultItem(imported, { ...draftFromCipher(imported), name: 'Renamed' });
  const synced = await loadVaultCoreSyncSnapshot(f.fetch, f.key, { force: true });
  const renamed = synced.ciphers.find((cipher) => cipher.id === imported.id);
  assert.ok(renamed);
  assert.equal(renamed.creationDate, created);
  assert.equal(renamed.revisionDate, revision);
  assert.equal(renamed.login?.passwordRevisionDate, passwordRevisionDate);

  const changedAt = '2026-10-05T00:00:00.000Z';
  ctx.mock.timers.setTime(Date.parse(changedAt));
  const login = await decryptSingleCipher(renamed, enc, mac);
  await f.actions.updateVaultItem(login, { ...draftFromCipher(login), loginPassword: 'changed after import' });
  const changed = f.snapshot().ciphers.find((cipher) => cipher.id === imported.id);
  assert.ok(changed);
  assert.equal(changed.creationDate, created);
  assert.equal(changed.revisionDate, changedAt);
  assert.equal(changed.login?.passwordRevisionDate, changedAt);
});

test('plaintext export and reimport re-encrypt every history entry, including ciphertext-like passwords', async (ctx) => {
  const f = await webVault(ctx);
  const item = (await f.storage.getCipher(f.id))!;
  const passwords = ['old value', '  ', '', '2.AAAA|BBBB|CCCC'];
  const passwordHistory = await Promise.all(passwords.map(async (value) => ({
    lastUsedDate: revision, password: await encrypt(value),
  })));
  await f.storage.saveCipher({ ...item, passwordHistory });
  const imported = await exportAndReimport(f);
  assert.deepEqual(imported.passwordHistory?.map((row) => row.decPassword), passwords);
  for (const [i, entry] of imported.passwordHistory!.entries()) {
    assert.equal(entry.lastUsedDate, revision);
    assert.notEqual(entry.password, passwords[i]);
    assert.notEqual(entry.password, passwordHistory[i].password);
  }
});

test('reimporting an empty folder keeps unfiled entries unfiled', async (ctx) => {
  const f = await webVault(ctx);
  const imported = await exportAndReimport(f);
  assert.equal(imported.folderId, null);
  assert.equal(f.snapshot().folders.length, 2);
});

test('JSON round trip keeps URL ordering, case, match rules and explicit folder relationships', async (ctx) => {
  const f = await webVault(ctx);
  const rules = [
    { uri: '', match: 0 },
    { uri: '  https://example.test/Exact  ', match: 3 },
    { uri: 'https://example.test/Foo', match: 3 },
    { uri: 'https://example.test/foo', match: 3 },
    { uri: 'https://example.test/foo', match: 2 },
  ];
  const item = (await f.storage.getCipher(f.id))!;
  const uris = await Promise.all(rules.map(async (row) => ({
    uri: await encrypt(row.uri), match: row.match, uriChecksum: null,
  })));
  await f.storage.saveCipher({ ...item, folderId: f.folderId, login: { ...item.login!, uris } });
  const imported = await exportAndReimport(f);
  assert.deepEqual(imported.login?.uris?.map(({ decUri, match }) => ({ uri: decUri, match })), rules);
  assert.ok(imported.folderId && imported.folderId !== f.folderId);
  assert.ok(f.snapshot().folders.some((folder) => folder.id === imported.folderId));
});

test('plaintext passkey values that resemble ciphertext are encrypted as entered', async (ctx) => {
  const f = await webVault(ctx);
  const opaque = '2.AAAA|BBBB|CCCC';
  await f.actions.importVault({
    folders: [], folderRelationships: [],
    ciphers: [{ type: 1, name: 'Passkey', login: { fido2Credentials: [{
      credentialId: 'example', keyValue: opaque, rpId: 'example.test', userDisplayName: '  Test  ',
    }] } }],
  }, { folderMode: 'none', targetFolderId: null });
  const item = f.snapshot().ciphers.find((cipher) => cipher.id !== f.id)!;
  const credential = item.login!.fido2Credentials![0];
  assert.notEqual(credential.keyValue, opaque);
  assert.equal(await decryptStr(String(credential.keyValue), enc, mac), opaque);
  assert.equal(await decryptStr(String(credential.userDisplayName), enc, mac), '  Test  ');
});

test('plaintext export uses the authenticated fallback for mixed keys before background repair', async (ctx) => {
  const f = await webVault(ctx);
  const source = (await f.storage.getCipher(f.id))!;
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(32).fill(4);
  const key = await encryptBw(new Uint8Array([...itemEnc, ...itemMac]), enc, mac);
  const name = await encryptBw(new TextEncoder().encode('Mixed'), itemEnc, itemMac);
  const passwordHistory = [{ password: await encrypt('older'), lastUsedDate: revision }];
  await f.storage.saveCipher({ ...source, key, name, passwordHistory });
  const imported = await exportAndReimport(f);
  assert.equal(imported.decName, 'Mixed');
  assert.equal(imported.login?.decPassword, 'secret');
  assert.equal(imported.passwordHistory?.[0].decPassword, 'older');
});

test('an unreadable password stops plaintext export instead of treating ciphertext as a password', async (ctx) => {
  const f = await webVault(ctx);
  const wrong = new Uint8Array(32).fill(99);
  const password = await encryptBw(new TextEncoder().encode('unreadable'), wrong, wrong);
  const item = f.snapshot().ciphers[0];
  await assert.rejects(buildPlainBitwardenJsonDocument({
    folders: [], ciphers: [{ ...item, login: { ...item.login, password } }],
    userEncB64: session.symEncKey, userMacB64: session.symMacKey,
  }));
});
