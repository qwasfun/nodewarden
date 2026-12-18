import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePublicUploadAttachment } from '../src/handlers/attachments';
import { cipherToResponse } from '../src/handlers/ciphers';
import { bytesToBase64, encryptBw, decryptStr, sha256Base64 } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { deleteCipher, updateCipher, buildCipherImportPayload, repairCipherKeyMismatches, repairCipherUriChecksums, repairVaultCiphers } from '../webapp/src/lib/api/vault';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { draftFromCipher } from '../webapp/src/components/vault/vault-page-helpers';
import { t as translate } from '../webapp/src/lib/i18n';

const owner = '00000000-0000-4000-8000-000000000001';
const otherOwner = '00000000-0000-4000-8000-000000000002';
const id = '00000000-0000-4000-8000-000000000003';
const otherId = '00000000-0000-4000-8000-000000000004';
const attachmentId = '00000000-0000-4000-8000-000000000005';
const revision = '2026-10-04T00:00:00.000Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);

async function fixture(ctx: TestContext) {
  // Execute production SQL in a fresh in-memory SQLite database. Only the D1
  // result wrapper and unrelated audit/notification integrations are substituted.
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER, data TEXT,
      reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE attachments(id TEXT PRIMARY KEY, cipher_id TEXT,
      file_name TEXT, size INTEGER, size_name TEXT, key TEXT);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE devices(user_id TEXT, push_token TEXT);
    CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT);
  `);
  // Interleave a second request at the database boundary, just before a cipher write.
  let competingWrite: (() => Promise<void>) | undefined;
  async function beforeWrite(sql: string) {
    if (!competingWrite || !/^(INSERT INTO|UPDATE) ciphers\b/i.test(sql.trim())) return;
    const compete = competingWrite;
    competingWrite = undefined;
    await compete();
  }
  const db: any = {
    batch: (statements: { all(): Promise<unknown> }[]) => Promise.all(statements.map((statement) => statement.all())),
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() {
          await beforeWrite(sql);
          const result = sqlite.prepare(sql).run(...values);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() {
          await beforeWrite(sql);
          return sqlite.prepare(sql).get(...values) ?? null;
        },
      };
      return statement;
    },
  };
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  const deletedBlobs: string[] = [];
  const notifications: any[] = [];
  const env: any = {
    DB: db,
    ATTACHMENTS: { delete: async (key: string) => { deletedBlobs.push(key); } },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async (_url: string, init: RequestInit) => { notifications.push(JSON.parse(init.body as string)); return new Response(null, { status: 204 }); } }),
    },
  };
  const storage = new StorageService(db);
  const base: any = {
    id, userId: owner, type: 1, name: await encrypt('Initial title'),
    notes: await encrypt('Notes'), favorite: false, folderId: null, key: null,
    login: { username: await encrypt('Username'), password: await encrypt('Password') },
    createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  await storage.saveCipher({ ...base, id: otherId, userId: otherOwner });
  const route = async (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) => {
    const request = new Request(`https://vault.example.test${path}`, {
      method, headers: { 'Content-Type': 'application/json', ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const response = await handleAuthenticatedRoute(request, env, owner, { id: owner } as any, path, method);
    assert.ok(response, `${method} ${path} must be handled`);
    return response;
  };
  const attachment = { id: attachmentId, cipherId: id, fileName: await encrypt('file.txt'), key: null, size: 7, sizeName: '7 B' };
  const beforeCipherWrite = (resume: () => Promise<void>) => { competingWrite = resume; };
  return { storage, base, env, sqlite, route, deletedBlobs, notifications, attachment, beforeCipherWrite };
}

test('whole-second SDK saves accept the current second and reject stale or fractional revisions', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.456Z' });
  const path = `/api/ciphers/${id}`;
  const name = await encrypt('Changed');
  for (const lastKnownRevisionDate of ['2026-10-03T23:59:59Z', revision]) {
    assert.equal((await f.route(path, 'PUT', { name, lastKnownRevisionDate })).status, 400);
  }
  assert.equal((await f.route(path, 'PUT', { name, lastKnownRevisionDate: '2026-10-04T00:00:00Z' })).status, 200);
});

test('cipher writes normalize blank optional passkey metadata without accepting plaintext', async (ctx) => {
  const f = await fixture(ctx);
  const credential = { creationDate: revision } as Record<string, unknown>;
  for (const key of ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'counter', 'discoverable']) {
    credential[key] = await encrypt(key);
  }
  const body = { name: f.base.name, type: 1, login: { fido2Credentials: [{
    ...credential, userHandle: '', userName: ' ', rpName: '', userDisplayName: await encrypt('Display name'),
  }] } };
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', body);
  assert.equal(response.status, 200);
  const expected = { ...body.login.fido2Credentials[0], userHandle: null, userName: null, rpName: null };
  assert.deepEqual((await response.json() as any).login.fido2Credentials, [expected]);
  assert.deepEqual((await f.storage.getCipherForUser(id, owner))?.login?.fido2Credentials, [expected]);

  const created = await f.route('/api/ciphers', 'POST', body);
  assert.equal(created.status, 200);
  assert.deepEqual((await created.json() as any).login.fido2Credentials, [expected]);
  const imported = await f.route('/api/ciphers/import', 'POST', { ciphers: [body] });
  assert.equal(imported.status, 200);
  const ciphers = await f.storage.getAllCiphers(owner);
  assert.equal(ciphers.length, 3);
  assert.ok(ciphers.every((cipher) => cipher.login?.fido2Credentials?.[0].rpName === null));

  for (const [key, value] of [['rpName', 'example.test'], ['discoverable', true], ['keyValue', '']] as const) {
    const rejected = await f.route(`/api/ciphers/${id}`, 'PUT', {
      ...body, login: { fido2Credentials: [{ ...credential, [key]: value }] },
    });
    assert.equal(rejected.status, 400);
    assert.match(await rejected.text(), new RegExp(`FIDO2 credential ${key} must be an encrypted string`));
  }
});

test('sync canonicalizes stored login aliases and reports passkey-only two-step verification across cache hits', async (ctx) => {
  const f = await fixture(ctx);
  const uri = await encrypt('https://example.test');
  const checksum = await encrypt('checksum');
  const login = { Username: f.base.login.username, Uris: [{ Uri: uri, UriChecksum: checksum, Match: 3, extra: 1 }] };
  await f.storage.saveCipher({ ...f.base, Login: login, login: { ...login, username: null } as any });

  const user = { id: owner, email: 'owner@example.test', status: 'active' } as any;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  let count = 0;
  const countPasskeys: StorageService['countAccountPasskeyCredentialsByUserId'] = async (userId, purpose) => {
    assert.equal(userId, owner);
    assert.equal(purpose, 'twoFactor');
    return count;
  };
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', countPasskeys);
  const cache = new Map<string, Response>();
  const previousCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: {
    match: async (request: Request) => cache.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => { cache.set(request.url, response); },
  } } });
  ctx.after(() => {
    if (previousCaches) Object.defineProperty(globalThis, 'caches', previousCaches);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const sync = async () => {
    const request = new Request('https://vault.example.test/api/sync?excludeDomains=true&excludeSends=true');
    const response = await handleAuthenticatedRoute(request, f.env, owner, user, '/api/sync', 'GET');
    assert.equal(response?.status, 200);
    return await response!.json() as any;
  };

  const initial = await sync();
  assert.equal(initial.profile.twoFactorEnabled, false);
  assert.equal(Object.hasOwn(initial.ciphers[0], 'Login'), false);
  assert.deepEqual(initial.ciphers[0].login, {
    username: null, uris: [{ uri, uriChecksum: checksum, match: 3, extra: 1 }], fido2Credentials: null,
  });
  count = 1;
  assert.equal((await sync()).profile.twoFactorEnabled, true);
  assert.equal((await (await f.route('/api/accounts/profile', 'GET')).json() as any).twoFactorEnabled, true);
  count = 0;
  assert.equal((await sync()).profile.twoFactorEnabled, false);
  assert.equal(cache.size, 2);
});

test('direct attachment upload preserves the revision from metadata creation for a subsequent cipher save', async (ctx) => {
  const f = await fixture(ctx);
  f.env.JWT_SECRET = 'synthetic-attachment-test-secret-for-signing';
  f.env.ATTACHMENTS.get = async () => null;
  let uploaded = '';
  f.env.ATTACHMENTS.put = async (_path: string, body: ReadableStream) => { uploaded = await new Response(body).text(); };
  const path = `/api/ciphers/${id}`;
  const created = await f.route(`${path}/attachment/v2`, 'POST', { fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7 });
  assert.equal(created.status, 200);
  const metadata = await created.json() as any;
  const lastKnownRevisionDate = metadata.cipherResponse.revisionDate;
  await new Promise((resolve) => setTimeout(resolve, 10));
  const upload = await handlePublicUploadAttachment(new Request(metadata.url, {
    method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' },
  }), f.env, id, metadata.attachmentId);
  assert.equal(upload.status, 201);
  assert.equal(uploaded, 'payload');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, lastKnownRevisionDate);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Changed'), lastKnownRevisionDate })).status, 200);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Stale'), lastKnownRevisionDate })).status, 400);
});

for (const method of ['PUT', 'POST']) {
  test(`${method} bulk soft delete and restore retain ownership and return restored items`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    const ids = [id, otherId, id, '00000000-0000-4000-8000-000000000099'];
    assert.equal((await f.route('/api/ciphers/delete', method, { ids })).status, 204);
    assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
    assert.equal((await f.storage.getCipherForUser(otherId, otherOwner))?.deletedAt, null);
    const response = await f.route('/api/ciphers/restore', method, { ids });
    assert.equal(response.status, 200);
    const body: any = await response.json();
    assert.equal(body.object, 'list');
    assert.equal(body.continuationToken, null);
    assert.equal(body.data.length, 1);
    assert.equal(body.data[0].id, id);
    assert.equal(body.data[0].deletedDate, null);
    assert.equal(body.data[0].attachments[0].id, attachmentId);
    assert.deepEqual(f.deletedBlobs, []);
    const empty: any = await (await f.route('/api/ciphers/restore', method, { ids: [] })).json();
    assert.deepEqual(empty.data, []);
  });
}

for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete-permanent', 'POST']]) {
  test(`${method} ${path} permanently deletes only owned items and their attachments`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    await f.storage.saveAttachment({ ...f.attachment, id: otherId, cipherId: otherId });
    assert.equal((await f.route(path, method, { ids: [id, otherId, id] })).status, 204);
    assert.equal(await f.storage.getCipherForUser(id, owner), null);
    assert.ok(await f.storage.getCipherForUser(otherId, otherOwner));
    assert.equal(await f.storage.getAttachment(attachmentId), null);
    assert.ok(await f.storage.getAttachment(otherId));
    assert.deepEqual(f.deletedBlobs, [`${id}/${attachmentId}`]);
  });
}

test('a bulk trash retry preserves the original deletion time and revision', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveCipher({ ...f.base, deletedAt: revision });
  await f.storage.saveAttachment(f.attachment);
  const response = await f.route('/api/ciphers/delete', 'PUT', { ids: [id, id] });
  assert.equal(response.status, 204);
  const item = await f.storage.getCipherForUser(id, owner);
  assert.equal(item?.deletedAt, revision);
  assert.equal(item?.updatedAt, revision);
  assert.ok(await f.storage.getAttachment(attachmentId));
  assert.deepEqual(f.deletedBlobs, []);
});

test('two Web trash requests leave the item and its attachment recoverable', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  const trash = () => deleteCipher((path, init) => f.route(path, init!.method!), id);
  const first = await trash();
  assert.ok(first.deletedDate);
  const second = await trash();
  assert.equal(second?.deletedDate, first.deletedDate);
  assert.deepEqual(f.deletedBlobs, []);
  const restored = await f.route(`/api/ciphers/${id}/restore`, 'PUT');
  assert.equal(restored.status, 200);
  const item = await (await f.route(`/api/ciphers/${id}`, 'GET')).json() as any;
  assert.equal(item.deletedDate, null);
  assert.equal(item.attachments[0].id, attachmentId);
});

test('retrying root DELETE cannot purge a trashed item, but explicit POST delete can', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'DELETE')).status, 200);
  assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'DELETE')).status, 200);
  assert.deepEqual(f.deletedBlobs, []);
  assert.equal((await f.route(`/api/ciphers/${id}/delete`, 'POST')).status, 204);
  assert.deepEqual(f.deletedBlobs, [`${id}/${attachmentId}`]);
  assert.equal(await f.storage.getCipherForUser(id, owner), null);
  assert.equal((await f.route(`/api/ciphers/${otherId}/delete`, 'POST')).status, 404);
});

test('invalid bulk requests are rejected without changing vault items', async (ctx) => {
  const f = await fixture(ctx);
  for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete', 'PUT'], ['/api/ciphers/restore', 'PUT']]) {
    assert.equal((await f.route(path, method, {})).status, 400);
    assert.equal((await f.route(path, method, { ids: 'invalid' })).status, 400);
  }
  assert.deepEqual(await f.storage.getCipherForUser(id, owner), await f.storage.getCipher(id));
  assert.equal((await f.storage.getCipherForUser(id, owner))?.deletedAt, null);
});

test('stale updates less than a second apart cannot bypass checks with attachment metadata', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.001Z' });
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  });
  assert.equal(response.status, 400);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, f.base.name);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('a write conflict detected after reading leaves attachment metadata untouched', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  const update = StorageService.prototype.updateCipherIfUnchanged;
  ctx.mock.method(StorageService.prototype, 'updateCipherIfUnchanged', async function (this: StorageService, cipher: any, expected: string) {
    await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:01.000Z' });
    return update.call(this, cipher, expected);
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  })).status, 400);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('concurrent saves from the same revision accept only one, even in the same millisecond', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Date, 'now', () => Date.parse(revision));
  const response = await Promise.all(['First title', 'Second title'].map(async (title) =>
    f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt(title), lastKnownRevisionDate: revision })
  ));
  assert.deepEqual(response.map((r) => r.status).sort(), [200, 400]);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, '2026-10-04T00:00:00.001Z');
});

for (const action of ['partial', 'delete', 'restore', 'archive', 'unarchive', 'attachment']) {
  test(`${action} preserves the password committed by a concurrent full edit`, async (ctx) => {
    const f = await fixture(ctx);
    const path = `/api/ciphers/${id}`;
    await f.storage.saveAttachment(f.attachment);
    if (action === 'restore') await f.storage.saveCipher({ ...f.base, deletedAt: revision });
    if (action === 'unarchive') await f.storage.saveCipher({ ...f.base, archivedAt: revision });
    const password = await encrypt('New password');
    let editedAt: string | undefined;
    f.beforeCipherWrite(async () => {
      const result = await f.route(path, 'PUT', { name: f.base.name, login: { password }, lastKnownRevisionDate: revision });
      assert.equal(result.status, 200);
      editedAt = (await result.json() as any).revisionDate;
    });
    const response = action === 'attachment'
      ? await f.route(`${path}/attachment/${attachmentId}`, 'DELETE')
      : await f.route(`${path}/${action}`, 'PUT', action === 'partial' ? { favorite: true } : undefined);
    assert.equal(response.status, 200);
    assert.ok(editedAt);
    const body = await response.json() as any;
    const item = await (await f.route(path, 'GET')).json() as any;
    assert.equal(item.login.password, password);
    assert.ok(item.revisionDate > editedAt);
    assert.equal(item.favorite, action === 'partial');
    assert.equal(!!item.deletedDate, action === 'delete');
    assert.equal(!!item.archivedDate, action === 'archive');
    assert.equal(item.attachments?.length ?? 0, action === 'attachment' ? 0 : 1);
    assert.deepEqual(action === 'attachment' ? body.cipher : body, item);
  });
}

test('metadata edits cannot resurrect a concurrently purged cipher or edit another user’s entry', async (ctx) => {
  const f = await fixture(ctx);
  f.beforeCipherWrite(() => f.storage.deleteCipher(id, owner));
  assert.equal((await f.route(`/api/ciphers/${id}/partial`, 'PUT', { favorite: true })).status, 404);
  assert.equal(await f.storage.getCipher(id), null);
  assert.equal((await f.route(`/api/ciphers/${otherId}/archive`, 'PUT')).status, 404);
  assert.equal((await f.storage.getCipher(otherId))?.archivedAt, null);
});

test('archiving a legacy entry leaves encrypted fields and unknown metadata intact', async (ctx) => {
  const f = await fixture(ctx);
  const data = { Login: { Password: await encrypt('Old password'), Fido2Credentials: [{ keyValue: 'opaque' }] }, custom: ['value'] };
  f.sqlite.prepare('UPDATE ciphers SET data = ? WHERE id = ?').run(JSON.stringify(data), id);
  assert.equal((await f.route(`/api/ciphers/${id}/archive`, 'PUT')).status, 200);
  const row = f.sqlite.prepare('SELECT data FROM ciphers WHERE id = ?').get(id);
  assert.deepEqual(JSON.parse(String(row?.data)), data);
});

async function encryptedPasskey() {
  const credential: Record<string, string> = { creationDate: revision };
  for (const key of ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'counter', 'discoverable']) {
    credential[key] = await encrypt(key);
  }
  return credential;
}

test('v1.8.2 imported passwords and passkeys remain readable through archive, unarchive and editing', async (ctx) => {
  const f = await fixture(ctx);
  const passkey = await encryptedPasskey();
  const Login = { Password: f.base.login.password, Fido2Credentials: [passkey], future: 'opaque' };
  // The old importer kept Login and spread it into login, then added eight defaults.
  const login = {
    ...Login, username: null, password: null, uris: null, totp: null, autofillOnPageLoad: null,
    fido2Credentials: null, uri: null, passwordRevisionDate: null,
  };
  await f.storage.saveCipher({ ...f.base, Login, login });
  const path = `/api/ciphers/${id}`;
  const assertLogin = (item: any) => {
    assert.equal(item.login.password, Login.Password);
    assert.deepEqual(item.login.fido2Credentials, [passkey]);
    assert.equal(item.login.future, 'opaque');
    assert.equal('Login' in item, false);
  };
  assertLogin(await (await f.route(`${path}/archive`, 'PUT')).json());
  const restored: any = await (await f.route('/api/ciphers/unarchive', 'PUT', { ids: [id] })).json();
  assertLogin(restored.data[0]);
  const stored = await f.storage.getCipherForUser(id, owner);
  assert.deepEqual(stored?.login, login);
  assert.deepEqual(stored?.Login, Login);
  assertLogin(await (await f.route(path, 'PUT', { name: await encrypt('Renamed') })).json());
  const edited: any = await (await f.route(path, 'PUT', {
    name: f.base.name, login: { ...login, password: null, fido2Credentials: null },
  })).json();
  assert.equal(edited.login.password, null);
  assert.equal(edited.login.fido2Credentials, null);
  assert.equal((await f.storage.getCipher(id))?.Login, undefined);
});

test('a stored clear or divergent legacy copy never revives an old password on archive', async (ctx) => {
  const f = await fixture(ctx);
  const Password = await encrypt('stale password');
  const login = {
    Password, username: null, password: null, totp: null, uris: null, uri: null,
    autofillOnPageLoad: null, fido2Credentials: null, passwordRevisionDate: null,
  };
  for (const Login of [{ Password, password: null }, { Password: await encrypt('different') }]) {
    await f.storage.saveCipher({ ...f.base, login, Login });
    const response = await f.route('/api/ciphers/' + id + '/archive', 'PUT');
    assert.equal(response.status, 200);
    assert.equal((await response.json() as any).login.password, null);
    const stored = await f.storage.getCipher(id);
    assert.deepEqual(stored?.login, login);
    assert.deepEqual(stored?.Login, Login);
  }
});

test('a competing deletion cannot be resurrected by a delayed update', async (ctx) => {
  const f = await fixture(ctx);
  const get = StorageService.prototype.getCipherForUser;
  ctx.mock.method(StorageService.prototype, 'getCipherForUser', async function (this: StorageService, ...args: [string, string]) {
    const result = await get.apply(this, args);
    await f.storage.deleteCipher(id, owner);
    return result;
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Delayed title') })).status, 400);
  assert.equal(await f.storage.getCipher(id), null);
});

test('normal legacy saves without a revision still work and nullable fields can be cleared', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Legacy title'), notes: null, fields: [] })).status, 200);
  const saved = await f.storage.getCipherForUser(id, owner);
  assert.equal(saved?.notes, null);
  assert.deepEqual(saved?.fields, []);
});

test('storage conditional updates cannot change another owner or recreate missing items', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await f.storage.updateCipherIfUnchanged({ ...f.base, userId: otherOwner }, revision), false);
  await f.storage.deleteCipher(id, owner);
  assert.equal(await f.storage.updateCipherIfUnchanged(f.base, revision), false);
  assert.equal(await f.storage.getCipher(id), null);
});

test('Web editing preserves linked IDs and field metadata through reorder, removal, encryption, storage and response', async (ctx) => {
  const f = await fixture(ctx);
  const extra = await encrypt('Future encrypted field');
  const cipher = {
    ...f.base,
    fields: [
      { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureValue: extra },
      { type: 0, name: await encrypt('Remove me'), value: await encrypt('Remove value') },
      { type: 1, name: await encrypt('Keep me'), value: await encrypt('Secret'), futureValue: extra },
    ],
  };
  await f.storage.saveCipher(cipher);
  const decrypted = await decryptSingleCipher(cipherToResponse(cipher) as any, enc, mac);
  const draft = draftFromCipher(decrypted);
  draft.customFields = [draft.customFields[2], draft.customFields[0]];
  draft.name = 'Edited title';
  const updated = await updateCipher((path, init) => f.route(path, init!.method!, JSON.parse(init!.body as string)), session, decrypted, draft);
  assert.equal(updated.fields?.length, 2);
  assert.equal('lastKnownRevisionDate' in updated, false);
  assert.equal(updated.fields?.[1].linkedId, 100);
  for (const field of updated.fields || []) {
    assert.equal((field as any).futureValue, extra);
    assert.equal('decName' in field, false);
    assert.equal('decValue' in field, false);
  }
  const roundtrip = await decryptSingleCipher(updated, enc, mac);
  assert.equal(roundtrip.decName, 'Edited title');
  assert.equal(roundtrip.fields?.[0].decValue, 'Secret');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.fields?.[1].linkedId, 100);
});

for (const [type, property] of [[3, 'card'], [4, 'identity'], [2, 'secureNote']] as const) {
  test(`Web editing ${property} keeps unknown encrypted values without sending decoded properties`, async (ctx) => {
    const f = await fixture(ctx);
    const extra = await encrypt('Future secret');
    const source = { ...f.base, type, login: null, [property]: { futureEncrypted: extra, decFutureEncrypted: 'Decoded secret', type: 0 } };
    await f.storage.saveCipher(source);
    const decrypted = await decryptSingleCipher(cipherToResponse(source) as any, enc, mac);
    const draft = draftFromCipher(decrypted);
    draft.name = 'Changed';
    let payload: any;
    const updated = await updateCipher((path, init) => { payload = JSON.parse(init!.body as string); return f.route(path, init!.method!, payload); }, session, decrypted, draft);
    assert.equal(payload[property].futureEncrypted, extra);
    assert.equal('decFutureEncrypted' in payload[property], false);
    assert.equal((updated as any)[property].futureEncrypted, extra);
  });
}

test('Web sends the revision captured at edit start and exposes a localized conflict while preserving the draft', async (ctx) => {
  const f = await fixture(ctx);
  const initial = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(initial);
  draft.name = 'Unsaved edit';
  const newer = { ...f.base, name: await encrypt('New remote title'), updatedAt: '2026-10-04T00:00:00.500Z' };
  await f.storage.saveCipher(newer);
  const synced = await decryptSingleCipher(cipherToResponse(newer) as any, enc, mac);
  let submitted: any;
  await assert.rejects(updateCipher((path, init) => {
    submitted = JSON.parse(init!.body as string);
    return f.route(path, init!.method!, submitted);
  }, session, synced, draft), (error: any) => {
    assert.equal(error.status, 400);
    assert.equal(error.message, translate('txt_item_changed_elsewhere'));
    return true;
  });
  assert.equal(submitted.lastKnownRevisionDate, revision);
  assert.equal(draft.name, 'Unsaved edit');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, newer.name);
});

test('plaintext import keeps linked field IDs attached to the encrypted field', async () => {
  const draft = importCipherToDraft({ type: 1, name: 'Imported', fields: [{ type: 3, name: 'Linked', value: null, linkedId: 100 }] }, '');
  assert.equal(draft.customFields[0].linkedId, 100);
  const payload: any = await buildCipherImportPayload(session, draft);
  assert.equal(payload.fields[0].linkedId, 100);
  assert.equal(await decryptStr(payload.fields[0].name, enc, mac), 'Linked');
  assert.equal('lastKnownRevisionDate' in payload, false);
});

test('a draft cannot be saved into a different item after the selection changes', async (ctx) => {
  const f = await fixture(ctx);
  const cipher = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(cipher);
  let requested = false;
  await assert.rejects(updateCipher(async () => { requested = true; return new Response(); }, session, { ...cipher, id: otherId }, draft));
  assert.equal(requested, false);
});

test('automatic item-key repair preserves linked metadata and the intentional revision-date behavior', async (ctx) => {
  const f = await fixture(ctx);
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(32).fill(4);
  const itemKey = new Uint8Array([...itemEnc, ...itemMac]);
  const extra = await encryptBw(new TextEncoder().encode('Future secret'), itemEnc, itemMac);
  const mixed = { ...f.base, key: await encryptBw(itemKey, enc, mac), fields: [
    { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureEncrypted: extra },
  ] };
  await f.storage.saveCipher(mixed);
  const decrypted = await decryptSingleCipher(cipherToResponse(mixed) as any, enc, mac);
  const repaired = await repairCipherKeyMismatches((path, init) =>
    f.route(path, init!.method!, JSON.parse(init!.body as string), init!.headers as Record<string, string>), session, [decrypted]);
  assert.equal(repaired, 1);
  const saved = (await f.storage.getCipherForUser(id, owner))!;
  assert.equal(saved.updatedAt, revision);
  assert.equal(saved.fields?.[0].linkedId, 100);
  assert.equal((saved.fields?.[0] as any).futureEncrypted, extra);
  assert.equal(await decryptStr(saved.name, itemEnc, itemMac), 'Initial title');
  assert.equal(await decryptStr(saved.fields![0].name!, itemEnc, itemMac), 'Linked username');
  assert.equal('lastKnownRevisionDate' in saved, false);
});

const itemEnc = new Uint8Array(32).fill(3);
const itemMac = new Uint8Array(32).fill(4);
const wrapItemKey = () => encryptBw(new Uint8Array([...itemEnc, ...itemMac]), enc, mac);

function vaultFetch(f: Awaited<ReturnType<typeof fixture>>) {
  return (path: string, init?: RequestInit) => f.route(
    path, init?.method ?? 'GET', init?.body ? JSON.parse(String(init.body)) : undefined,
    init?.headers as Record<string, string> | undefined
  );
}

test('repair of an SSH key with encrypted empty public fields preserves the private key and extensions', async (ctx) => {
  const f = await fixture(ctx);
  const extra = await encrypt('extension');
  const sshKey = {
    privateKey: await encrypt('  private key\n'), publicKey: await encrypt(''), keyFingerprint: await encrypt(''), extra,
  };
  await f.storage.saveCipher({ ...f.base, type: 5, login: null, sshKey, key: await wrapItemKey() });
  const fetch = vaultFetch(f);
  const get = async () => decryptSingleCipher(await (await fetch(`/api/ciphers/${id}`)).json() as any, enc, mac);
  const before = await get();
  assert.equal(before.sshKey?.decPrivateKey, '  private key\n');
  assert.equal(await repairCipherKeyMismatches(fetch, session, [before]), 1);
  const after = await get();
  assert.equal(after.sshKey?.decPrivateKey, '  private key\n');
  assert.equal(after.sshKey?.extra, extra);
  assert.equal(await decryptStr(after.sshKey?.privateKey, itemEnc, itemMac), '  private key\n');
  for (const field of [after.sshKey?.publicKey, after.sshKey?.keyFingerprint, after.sshKey?.fingerprint]) {
    assert.ok(field);
    assert.equal(await decryptStr(field, itemEnc, itemMac), '');
  }
  assert.equal(await repairCipherKeyMismatches(fetch, session, [after]), 0);
  await updateCipher(fetch, session, after, { ...draftFromCipher(after), name: 'New title' });
  const edited = await get();
  assert.equal(edited.sshKey?.decPrivateKey, before.sshKey?.decPrivateKey);
  assert.equal(edited.sshKey?.extra, extra);
});

test('repair and later title edits retain whitespace passwords and encrypted password history', async (ctx) => {
  const f = await fixture(ctx);
  const extra = await encrypt('opaque extension');
  const passwordHistory = [{ password: await encrypt(' \t'), lastUsedDate: revision, extra }];
  await f.storage.saveCipher({
    ...f.base, key: await wrapItemKey(), login: { password: await encrypt('   ') }, passwordHistory,
  });
  const fetch = vaultFetch(f);
  const get = async () => decryptSingleCipher(await (await fetch(`/api/ciphers/${id}`)).json() as any, enc, mac);
  const before = await get();
  assert.equal(await repairCipherKeyMismatches(fetch, session, [before]), 1);
  const repaired = await get();
  assert.equal(await decryptStr(repaired.login?.password, itemEnc, itemMac), '   ');
  assert.equal(await decryptStr(repaired.passwordHistory?.[0].password, itemEnc, itemMac), ' \t');
  assert.equal(repaired.passwordHistory?.[0].extra, extra);
  const draft = draftFromCipher(repaired);
  draft.name = 'Changed';
  await updateCipher(fetch, session, repaired, draft);
  const edited = await get();
  assert.equal(edited.login?.decPassword, '   ');
  assert.equal(edited.passwordHistory?.[0].decPassword, ' \t');
  assert.equal(edited.passwordHistory?.[0].extra, extra);
  assert.equal(edited.passwordHistory?.[0].lastUsedDate, revision);
  await updateCipher(fetch, session, edited, { ...draftFromCipher(edited), loginPassword: '' });
  const cleared = await get();
  assert.equal(cleared.login?.password, null);
  assert.deepEqual(cleared.passwordHistory?.map((entry) => entry.decPassword), ['   ', ' \t']);
});

test('repair verifies URL checksums over the exact original text without sending decoded fields', async (ctx) => {
  const f = await fixture(ctx);
  const exact = '  https://example.test/Aa?value=x  ';
  const uri = await encrypt(exact);
  const login = { ...f.base.login, uris: [{ uri, match: 3, extra: 'retained' }] };
  await f.storage.saveCipher({ ...f.base, login });
  const fetch = vaultFetch(f);
  const checkedFetch = (path: string, init?: RequestInit) => {
    assert.doesNotMatch(String(init?.body), /"dec[A-Z]|example\.test/);
    return fetch(path, init);
  };
  const get = async () => decryptSingleCipher(await (await fetch('/api/ciphers/' + id)).json() as any, enc, mac);
  const before = await get();
  assert.equal(await repairCipherUriChecksums(checkedFetch, session, [before]), 1);
  const after = await get();
  const entry = after.login!.uris![0];
  assert.equal(await decryptStr(entry.uriChecksum, enc, mac), await sha256Base64(exact));
  assert.equal(entry.uri, uri);
  assert.equal(entry.extra, 'retained');
  assert.equal(await repairCipherUriChecksums(checkedFetch, session, [after]), 0);
  // A legacy mixed-key item must be consistent after the very first repair.
  const notes = await encryptBw(new TextEncoder().encode('Unchanged'), itemEnc, itemMac);
  await f.storage.saveCipher({ ...f.base, login, notes, key: await wrapItemKey() });
  assert.equal(await repairVaultCiphers(checkedFetch, session, [await get()]), 1);
  const mixed = await get();
  assert.equal(mixed.notes, notes);
  assert.equal(mixed.login?.uris?.[0].decUri, exact);
  assert.equal(await decryptStr(mixed.login?.uris?.[0].uriChecksum, itemEnc, itemMac), await sha256Base64(exact));
  assert.equal(await repairVaultCiphers(checkedFetch, session, [mixed]), 0);
});

test('automatic repairs skip unresolved values, unauthenticated URLs and snapshots without a revision', async (ctx) => {
  const f = await fixture(ctx);
  const login = { ...f.base.login, uris: [{ uri: await encrypt('https://example.test') }] };
  const before = await decryptSingleCipher(cipherToResponse({ ...f.base, login }) as any, enc, mac);
  const wrong = await encryptBw(new TextEncoder().encode('untouched'), itemEnc, itemMac);
  const stale = { ...before, login: { ...before.login, uris: [{ uri: wrong, decUri: 'stale' }] } };
  const never = async () => { throw new Error('unsafe repair was attempted'); };
  assert.equal(await repairCipherUriChecksums(never, session, [
    { ...before, unresolved: true }, { ...before, revisionDate: undefined }, stale,
  ]), 0);
  assert.equal(await repairCipherKeyMismatches(never, session, [
    { ...before, key: wrong }, { ...before, key: await wrapItemKey(), unresolved: true },
    { ...before, key: await wrapItemKey(), login: { ...before.login, fido2Credentials: [await encryptedPasskey()] } },
  ]), 0);
});

test('a conflict during automatic repair preserves the concurrent edit and permits other repairs', async (ctx) => {
  const f = await fixture(ctx);
  const secondId = crypto.randomUUID();
  const first = { ...f.base, key: await wrapItemKey() };
  const second = { ...first, id: secondId };
  await f.storage.saveCipher(first);
  await f.storage.saveCipher(second);
  const pending = await Promise.all([first, second].map((c) => decryptSingleCipher(cipherToResponse(c) as any, enc, mac)));
  const password = await encrypt('new password');
  const updated = await f.route('/api/ciphers/' + id, 'PUT', { ...first, login: { password } });
  assert.equal(updated.status, 200);
  assert.equal(await repairCipherKeyMismatches(vaultFetch(f), session, pending), 1);
  assert.equal((await f.storage.getCipher(id))?.login?.password, password);
  assert.equal(await decryptStr((await f.storage.getCipher(secondId))?.login?.password, itemEnc, itemMac), 'Password');
});

test('the server refuses lossy repair requests from an older Web client', async (ctx) => {
  const f = await fixture(ctx);
  const key = await wrapItemKey();
  const path = `/api/ciphers/${id}`;
  const headers = { 'X-NodeWarden-Web': '1' };
  const { name, notes } = f.base;
  const body = { name, notes, key, preserveRevisionDate: true, lastKnownRevisionDate: revision };
  const login = { password: await encrypt('   ') };
  await f.storage.saveCipher({ ...f.base, key, login });
  const response = await f.route(path, 'PUT', { ...body, login: { password: null } }, headers);
  assert.equal(response.status, 400);
  assert.equal((await f.storage.getCipher(id))?.login?.password, login.password);
  const sshKey = { privateKey: await encrypt('secret'), publicKey: await encrypt(''), keyFingerprint: await encrypt('') };
  await f.storage.saveCipher({ ...f.base, login: null, type: 5, key, sshKey });
  const incomplete = { ...sshKey, publicKey: null, keyFingerprint: null };
  assert.equal((await f.route(path, 'PUT', { ...body, type: 5, sshKey: incomplete }, headers)).status, 400);
  assert.deepEqual((await f.storage.getCipher(id))?.sshKey, sshKey);
});

test('incomplete SSH data is rejected on create, edit and import without removing the saved key', async (ctx) => {
  const f = await fixture(ctx);
  const sshKey = { privateKey: await encrypt('secret'), publicKey: await encrypt(''), keyFingerprint: await encrypt('') };
  await f.storage.saveCipher({ ...f.base, type: 5, login: null, sshKey });
  const body = { type: 5, name: f.base.name, sshKey: { ...sshKey, keyFingerprint: null } };
  assert.equal((await f.route('/api/ciphers', 'POST', body)).status, 400);
  assert.equal((await f.route('/api/ciphers/' + id, 'PUT', body)).status, 400);
  assert.equal((await f.route('/api/ciphers/import', 'POST', { ciphers: [body] })).status, 400);
  assert.deepEqual((await f.storage.getCipher(id))?.sshKey, sshKey);
  assert.equal((await f.storage.getAllCiphers(owner)).length, 1);
});

test('a damaged item key prevents an edit even when legacy values still decrypt with the user key', async (ctx) => {
  const f = await fixture(ctx);
  const damaged = { ...f.base, key: await encrypt('too short') };
  const cipher = await decryptSingleCipher(cipherToResponse(damaged) as any, enc, mac);
  assert.equal(cipher.login?.decPassword, 'Password');
  let requested = false;
  const fetch = async () => { requested = true; return Response.json({}); };
  await assert.rejects(updateCipher(fetch, session, cipher, draftFromCipher(cipher)));
  assert.equal(requested, false);
});

test('editing a title preserves encrypted empty URLs, case-sensitive paths and distinct match rules', async (ctx) => {
  const f = await fixture(ctx);
  const entries = [
    { uri: '', match: 3 }, { uri: 'https://example.test/Foo', match: 3 },
    { uri: 'https://example.test/foo', match: 3 }, { uri: 'https://example.test/foo', match: 2 },
  ];
  const uris = await Promise.all(entries.map(async ({ uri, match }) => ({ uri: await encrypt(uri), match })));
  await f.storage.saveCipher({ ...f.base, login: { ...f.base.login, uris } });
  const fetch = vaultFetch(f);
  const before = await decryptSingleCipher(await (await fetch(`/api/ciphers/${id}`)).json() as any, enc, mac);
  const draft = draftFromCipher(before);
  assert.equal(draft.loginUris[0].uri, '');
  draft.name = 'Renamed';
  const after = await decryptSingleCipher(await updateCipher(fetch, session, before, draft), enc, mac);
  assert.deepEqual(after.login?.uris?.map(({ decUri, match }) => ({ uri: decUri, match })), entries);
});

test('editing a passkey list honors deletion, keeps encrypted extensions and omits decoded helpers', async (ctx) => {
  const f = await fixture(ctx);
  const chosen = { ...await encryptedPasskey(), futureEncrypted: await encrypt('extra') };
  const removed = await encryptedPasskey();
  await f.storage.saveCipher({ ...f.base, login: { ...f.base.login, fido2Credentials: [removed, chosen] } });
  const fetch = vaultFetch(f);
  const before = await decryptSingleCipher(await (await fetch(`/api/ciphers/${id}`)).json() as any, enc, mac);
  const draft = draftFromCipher(before);
  draft.loginFido2Credentials = [{ ...draft.loginFido2Credentials[1], decFutureEncrypted: 'temporary' }];
  const edited = await updateCipher(fetch, session, before, draft);
  assert.deepEqual(edited.login?.fido2Credentials?.map((entry) => entry.credentialId), [chosen.credentialId]);
  assert.equal(edited.login?.fido2Credentials?.[0].futureEncrypted, chosen.futureEncrypted);
  assert.equal(edited.login?.fido2Credentials?.[0].decFutureEncrypted, undefined);
  const current = await decryptSingleCipher(edited, enc, mac);
  await updateCipher(fetch, session, current, { ...draftFromCipher(current), loginFido2Credentials: [] });
  assert.equal((await f.storage.getCipher(id))?.login?.fido2Credentials, null);
});

test('an unnamed linked field hidden from the editor survives an unrelated edit', async (ctx) => {
  const f = await fixture(ctx);
  const future = await encrypt('metadata');
  const fields = [{ type: 3, name: await encrypt(''), value: null, linkedId: 100, future }];
  await f.storage.saveCipher({ ...f.base, fields });
  const fetch = vaultFetch(f);
  const before = await decryptSingleCipher(await (await fetch(`/api/ciphers/${id}`)).json() as any, enc, mac);
  const updated = await updateCipher(fetch, session, before, { ...draftFromCipher(before), name: 'New title' });
  const field = updated.fields?.[0];
  assert.equal(field?.linkedId, 100);
  assert.equal((field as any).future, future);
  assert.equal(await decryptStr(field?.name, enc, mac), '');
  assert.equal(field?.value, null);
  const userDraft = draftFromCipher(before);
  userDraft.customFields = [{ type: 1, label: '', value: 'Missing label' }];
  await assert.rejects(updateCipher(fetch, session, before, userDraft), (error: Error) =>
    error.message === translate('txt_field_label_is_required'));
});
