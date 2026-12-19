import assert from 'node:assert/strict';
import { createHmac, pbkdf2Sync } from 'node:crypto';
import test, { type TestContext } from 'node:test';
import { handleChangePassword, handleGetProfile } from '../src/handlers/accounts';
import { handlePrelogin, handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { createTestDatabase } from './test-d1';
import {
  completePasskeyPasswordLogin, performPasswordLogin, performRecoverTwoFactorLogin,
  performTotpLogin, performUnlock,
} from '../webapp/src/lib/app-auth';
import { changeMasterPassword, deriveLoginHash, unlockVaultKey } from '../webapp/src/lib/api/auth';
import { encryptBw } from '../webapp/src/lib/crypto';
import { unlockOfflineVault } from '../webapp/src/lib/offline-auth';

const email = 'fixture@example.test';
const mixedEmail = '  Fixture@Example.TEST ';
const password = 'Test only 密码 1234!';
const defaultIterations = 600_000;
const vaultKey = Buffer.from(Array.from({ length: 64 }, (_, index) => index));
const vaultKeys = {
  symEncKey: vaultKey.subarray(0, 32).toString('base64'),
  symMacKey: vaultKey.subarray(32).toString('base64'),
};

function installGlobal(ctx: TestContext, name: string, value: unknown) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { value, configurable: true });
  ctx.after(() => {
    if (saved) Object.defineProperty(globalThis, name, saved);
    else Reflect.deleteProperty(globalThis, name);
  });
}

function browser(ctx: TestContext) {
  const storage = new Map<string, string>();
  installGlobal(ctx, 'localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  const navigator = { onLine: true, userAgent: 'Fixture', platform: 'Fixture' };
  installGlobal(ctx, 'navigator', navigator);
  installGlobal(ctx, 'window', { setTimeout, clearTimeout });
  return { storage, navigator };
}

function expectedLoginHash(master: Buffer, value: string) {
  return Buffer.from(pbkdf2Sync(master, value, 1, 32, 'sha256')).toString('base64');
}

async function fixture(master: Buffer) {
  const expand = (info: string) => createHmac('sha256', master).update(info).update(Buffer.of(1)).digest();
  const Key = await encryptBw(vaultKey, expand('enc'), expand('mac'));
  const hash = expectedLoginHash(master, password);
  return { token: { access_token: 'fixture', Key }, hash, profile: { email, key: Key, id: 'fixture' } };
}

test('password login reads the normalized account prelogin settings before requesting a token', async (ctx) => {
  browser(ctx);
  const iterations = 710_000;
  const account = await fixture(pbkdf2Sync(password, email, iterations, 32, 'sha256'));
  const requests: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    requests.push(path);
    if (path === '/identity/accounts/prelogin') {
      assert.deepEqual(JSON.parse(String(init.body)), { email });
      return Response.json({ kdf: 0, kdfIterations: iterations });
    }
    if (path === '/identity/connect/token') {
      const body = new URLSearchParams(String(init.body));
      assert.equal(body.get('username'), email);
      assert.equal(body.get('password'), account.hash);
      return Response.json({ ...account.token, Kdf: 0, KdfIterations: iterations });
    }
    assert.equal(path, '/api/accounts/profile');
    return Response.json(account.profile);
  });
  const result = await performPasswordLogin(mixedEmail, password, defaultIterations);
  assert.equal(result.kind, 'success');
  await result.login.profilePromise;
  assert.equal(result.login.session.symEncKey, vaultKeys.symEncKey);
  assert.deepEqual(requests, ['/identity/accounts/prelogin', '/identity/connect/token', '/api/accounts/profile']);
});

// Fixed Node crypto.argon2Sync vectors, so this suite also works on Node 22.
// Argon2id uses SHA-256(normalized email) as the nonce and memory in KiB.
const argonSettings = { kdf: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 2 };
const argonMaster = Buffer.from('3JQvjw0D3nht+o0hxPLmOzzy9WPcx/hEpB7EadznD+0=', 'base64');

test('Argon2id recovery and the subsequent login use the same account hash and unlock the vault', async (ctx) => {
  browser(ctx);
  const account = await fixture(argonMaster);
  const requests: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    requests.push(path);
    if (path === '/identity/accounts/prelogin') return Response.json(argonSettings);
    if (path === '/identity/accounts/recover-2fa') {
      assert.deepEqual(JSON.parse(String(init.body)), { email, recoveryCode: 'test-code', masterPasswordHash: account.hash });
      return Response.json({ newRecoveryCode: 'new-code' });
    }
    if (path === '/identity/connect/token') {
      assert.equal(new URLSearchParams(String(init.body)).get('password'), account.hash);
      return Response.json(account.token);
    }
    assert.equal(path, '/api/accounts/profile');
    return Response.json(account.profile);
  });
  const result = await performRecoverTwoFactorLogin(mixedEmail, password, ' test-code ', defaultIterations);
  assert.equal(result.newRecoveryCode, 'new-code');
  assert.ok(result.login);
  await result.login.profilePromise;
  assert.equal(result.login.session.symMacKey, vaultKeys.symMacKey);
  assert.deepEqual(requests, ['/identity/accounts/prelogin', '/identity/accounts/recover-2fa', '/identity/connect/token', '/api/accounts/profile']);
});

test('default PBKDF2 accounts still work with a legacy prelogin that omits iterations', async (ctx) => {
  ctx.mock.method(globalThis, 'fetch', async () => Response.json({ kdf: 0 }));
  const result = await deriveLoginHash(mixedEmail, password, defaultIterations);
  assert.deepEqual(Buffer.from(result.masterKey), pbkdf2Sync(password, email, defaultIterations, 32, 'sha256'));
});

test('consolidated prelogin settings also work for master password verification', async (ctx) => {
  ctx.mock.method(globalThis, 'fetch', async () => Response.json({
    kdfSettings: { kdfType: 1, iterations: 2, memory: 16, parallelism: 2 },
  }));
  const result = await deriveLoginHash(mixedEmail, password, defaultIterations);
  assert.deepEqual(Buffer.from(result.masterKey), argonMaster);
});

test('malformed or unsupported account settings never trigger a password request', async (ctx) => {
  browser(ctx);
  let payload: unknown;
  let tokenRequests = 0;
  ctx.mock.method(globalThis, 'fetch', async (path: string) => {
    if (path === '/identity/accounts/prelogin') return Response.json(payload);
    tokenRequests++;
    return Response.json({}, { status: 400 });
  });
  for (payload of [
    { kdf: 9, kdfIterations: 2 },
    { kdf: 0, kdfIterations: -1 },
    { kdf: 0, kdfIterations: 100_000.5 },
    { ...argonSettings, kdf: undefined },
    { ...argonSettings, kdfIterations: undefined },
    { ...argonSettings, kdfMemory: null },
    { ...argonSettings, kdfParallelism: 0 },
    { ...argonSettings, kdfIterations: 999_999 },
    { ...argonSettings, kdfMemory: 999_999 },
    null,
  ]) {
    await assert.rejects(performPasswordLogin(email, password, defaultIterations));
    assert.equal(tokenRequests, 0);
  }
});

test('two-factor login carries Argon2id settings through a minimal token response into offline unlock', async (ctx) => {
  const { navigator, storage } = browser(ctx);
  const account = await fixture(argonMaster);
  let logins = 0;
  let prelogins = 0;
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.ok(navigator.onLine);
    if (path === '/identity/accounts/prelogin') {
      prelogins++;
      return Response.json(argonSettings);
    }
    if (path === '/identity/connect/token') {
      const request = new URLSearchParams(String(init.body));
      assert.equal(request.get('password'), account.hash);
      if (++logins === 1) return Response.json({ TwoFactorProviders: [0] }, { status: 400 });
      assert.equal(request.get('twoFactorToken'), '123456');
      return Response.json(account.token);
    }
    assert.equal(path, '/api/accounts/profile');
    return Response.json(account.profile);
  });
  const challenge = await performPasswordLogin(email, password, defaultIterations);
  assert.equal(challenge.kind, 'totp');
  const login = await performTotpLogin(challenge.pendingTotp, '123456', false);
  await login.profilePromise;
  navigator.onLine = false;
  const offline = await performUnlock({ email }, null, password, defaultIterations);
  assert.equal(offline.kind, 'success');
  assert.equal(offline.login.session.symEncKey, vaultKeys.symEncKey);
  assert.equal(offline.login.session.accessToken, undefined);
  assert.equal(offline.login.freshMasterPasswordHash, null);
  assert.equal(logins, 2);
  assert.equal(prelogins, 1);
  await assert.rejects(unlockOfflineVault({ email: 'other@example.test' }, null, password));
  for (const value of storage.values()) {
    for (const secret of [password, account.hash, argonMaster.toString('base64'), vaultKeys.symEncKey]) {
      assert.ok(!value.includes(secret));
    }
  }
});

test('passkey password completion uses the full token settings and supports offline unlock', async (ctx) => {
  browser(ctx);
  const account = await fixture(argonMaster);
  ctx.mock.method(globalThis, 'fetch', async (path: string) => {
    assert.equal(path, '/api/accounts/profile');
    return Response.json(account.profile);
  });
  const login = await completePasskeyPasswordLogin({
    email, kdfIterations: 2, token: { ...account.token, Kdf: 1, KdfIterations: 2, KdfMemory: 16, KdfParallelism: 2 },
  }, password);
  await login.profilePromise;
  assert.equal(login.freshMasterPasswordHash, account.hash);
  const offline = await unlockOfflineVault({ email }, null, password);
  assert.equal(offline.session.symMacKey, vaultKeys.symMacKey);
});

test('a legacy offline record works without requests, then online unlock refreshes changed KDF settings', async (ctx) => {
  const { navigator, storage } = browser(ctx);
  const old = await fixture(pbkdf2Sync(password, email, 710_000, 32, 'sha256'));
  const account = await fixture(argonMaster);
  storage.set('nodewarden.web.offline-unlock.v1', JSON.stringify({
    version: 1, email, profileKey: old.token.Key, kdfIterations: 710_000, savedAt: 1,
  }));
  const requests: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    requests.push(path);
    if (path === '/identity/accounts/prelogin') return Response.json(argonSettings);
    if (path === '/identity/connect/token') {
      assert.equal(new URLSearchParams(String(init.body)).get('password'), account.hash);
      return Response.json({ ...account.token, Kdf: 1, KdfIterations: 2, KdfMemory: 16, KdfParallelism: 2 });
    }
    assert.equal(path, '/api/accounts/profile');
    return Response.json(account.profile);
  });
  navigator.onLine = false;
  const offline = await performUnlock({ email }, null, password, defaultIterations);
  assert.equal(offline.kind, 'success');
  assert.deepEqual(requests, []);
  navigator.onLine = true;
  const online = await performUnlock({ email }, null, password, defaultIterations);
  assert.equal(online.kind, 'success');
  await online.login.profilePromise;
  assert.equal(online.login.freshMasterPasswordHash, account.hash);
  assert.deepEqual(requests, ['/identity/accounts/prelogin', '/identity/connect/token', '/api/accounts/profile']);
  assert.equal((await unlockOfflineVault({ email }, null, password)).profile.key, account.token.Key);
});

test('if prelogin loses network connectivity only the cached account can unlock offline', async (ctx) => {
  const { storage } = browser(ctx);
  const account = await fixture(pbkdf2Sync(password, email, 710_000, 32, 'sha256'));
  storage.set('nodewarden.web.offline-unlock.v1', JSON.stringify({
    version: 1, email, profileKey: account.token.Key, kdfIterations: 710_000, savedAt: 1,
  }));
  const paths: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string) => {
    paths.push(path.split('?')[0]);
    throw new TypeError('offline');
  });
  const result = await performUnlock({ email }, null, password, defaultIterations);
  assert.equal(result.kind, 'success');
  assert.equal(result.login.session.symMacKey, vaultKeys.symMacKey);
  assert.equal(result.login.freshMasterPasswordHash, null);
  assert.deepEqual(paths, ['/identity/accounts/prelogin', '/api/web-bootstrap']);
});

test('changing the master password preserves Argon2id and rewraps the same vault key', async (ctx) => {
  const account = await fixture(argonMaster);
  const nextPassword = 'New password for tests!';
  const nextMaster = Buffer.from('OD0bCmYRE3DX0VFAL9HJYWtBi0gk2djf589xveVTx8w=', 'base64');
  let updates = 0;
  ctx.mock.method(globalThis, 'fetch', async (path: string) => {
    assert.equal(path, '/identity/accounts/prelogin');
    return Response.json(argonSettings);
  });
  await changeMasterPassword(async (path, init) => {
    updates++;
    assert.equal(path, '/api/accounts/password');
    const body = JSON.parse(String(init?.body));
    const expected = { kdfType: 1, iterations: 2, memory: 16, parallelism: 2 };
    assert.deepEqual(body.authenticationData.kdf, expected);
    assert.deepEqual(body.unlockData.kdf, expected);
    assert.equal(body.masterPasswordHash, account.hash);
    assert.equal(body.authenticationData.salt, email);
    assert.equal(body.unlockData.salt, email);
    assert.equal(body.authenticationData.masterPasswordAuthenticationHash, expectedLoginHash(nextMaster, nextPassword));
    assert.deepEqual(await unlockVaultKey(body.unlockData.masterKeyWrappedUserKey, nextMaster), vaultKeys);
    return Response.json({});
  }, {
    email: mixedEmail, currentPassword: password, newPassword: nextPassword,
    currentIterations: defaultIterations, profileKey: account.token.Key,
  });
  assert.equal(updates, 1);
});

test('Web login, password change and subsequent unlock agree with local identity handlers', async (ctx) => {
  browser(ctx);
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  const env = { DB, JWT_SECRET: crypto.randomUUID(), NOTIFICATIONS_HUB: {
    idFromName: (name: string) => name,
    get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
  } } as unknown as Env;
  const owner = crypto.randomUUID();
  const userFetch = async (path: string, init?: RequestInit) => {
    const request = new Request('http://localhost' + path, init);
    if (path === '/identity/accounts/prelogin') return handlePrelogin(request, env);
    if (path === '/identity/connect/token') return handleToken(request, env);
    if (path === '/api/accounts/profile') return handleGetProfile(request, env, owner);
    if (path === '/api/accounts/password') return handleChangePassword(request, env, owner);
    throw new Error('Unexpected endpoint ' + path);
  };
  ctx.mock.method(globalThis, 'fetch', userFetch);
  const now = new Date().toISOString();
  for (const settings of [
    { kdf: 0, kdfIterations: defaultIterations, kdfMemory: null, kdfParallelism: null },
    { kdf: 0, kdfIterations: 710_000, kdfMemory: null, kdfParallelism: null },
    argonSettings,
  ]) {
    const account = await fixture(settings.kdf === 1 ? argonMaster : pbkdf2Sync(password, email, settings.kdfIterations, 32, 'sha256'));
    const verifier = await new AuthService(env).hashPasswordServer(account.hash);
    sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,
      security_stamp,role,created_at,updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'user', ?, ?)
      ON CONFLICT(id) DO UPDATE SET master_password_hash=excluded.master_password_hash,key=excluded.key,
      kdf_type=excluded.kdf_type,kdf_iterations=excluded.kdf_iterations,kdf_memory=excluded.kdf_memory,
      kdf_parallelism=excluded.kdf_parallelism`)
      .run(owner, email, verifier, account.token.Key, settings.kdf, settings.kdfIterations,
        settings.kdfMemory, settings.kdfParallelism, crypto.randomUUID(), now, now);
    const login = await performPasswordLogin(mixedEmail, password, defaultIterations);
    assert.equal(login.kind, 'success');
    const profile = await login.login.profilePromise;
    assert.equal(login.login.session.symEncKey, vaultKeys.symEncKey);
    const newPassword = 'New password for tests!';
    await changeMasterPassword(userFetch, {
      email: mixedEmail, currentPassword: password, newPassword,
      currentIterations: defaultIterations, profileKey: profile.key,
    });
    const result = await performUnlock({ email }, null, newPassword, defaultIterations);
    assert.equal(result.kind, 'success');
    await result.login.profilePromise;
    assert.equal(result.login.session.symMacKey, vaultKeys.symMacKey);
  }
});

test('an explicit prelogin refusal cannot be mistaken for an offline connection', async (ctx) => {
  const { storage } = browser(ctx);
  const account = await fixture(pbkdf2Sync(password, email, 710_000, 32, 'sha256'));
  storage.set('nodewarden.web.offline-unlock.v1', JSON.stringify({
    version: 1, email, profileKey: account.token.Key, kdfIterations: 710_000, savedAt: 1,
  }));
  const paths: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (path: string) => {
    paths.push(path);
    if (path === '/identity/accounts/prelogin') return Response.json({}, { status: 429 });
    throw new TypeError('Unexpected connection attempt');
  });
  const result = await performUnlock({ email }, null, password, defaultIterations);
  assert.equal(result.kind, 'error');
  assert.deepEqual(paths, ['/identity/accounts/prelogin']);
});
