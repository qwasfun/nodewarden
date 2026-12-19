import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { createTestDatabase } from './test-d1';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { decryptPasswordProtectedExport, readBitwardenZipPayload } from '../webapp/src/components/ImportPage';
import { buildCipherImportPayload, importCiphers, unarchiveCipher } from '../webapp/src/lib/api/vault';
import { loadVaultCoreSyncSnapshot } from '../webapp/src/lib/api/vault-sync';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { bytesToBase64, decryptStr, encryptBw } from '../webapp/src/lib/crypto';
import {
  attachNodeWardenEncryptedAttachmentPayload, buildAccountEncryptedBitwardenJsonString,
  buildBitwardenZipBytes, buildNodeWardenPlainJsonDocument,
  buildPasswordProtectedBitwardenJsonString, buildPlainBitwardenJsonDocument,
  encryptZipBytesWithPassword,
} from '../webapp/src/lib/export-formats';
import { normalizeBitwardenEncryptedAccountImport, normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';

const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const session = { email: 'test@example.test', symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (text: string) => encryptBw(new TextEncoder().encode(text), enc, mac);
const archived = '2023-01-02T03:04:05.678Z';
const revision = '2024-01-02T03:04:05.679Z';

async function vault(ctx: TestContext) {
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  const owner = crypto.randomUUID();
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?,?,'fixture','fixture',0,600000,'fixture','admin',?,?)`)
    .run(owner, session.email, revision, revision);
  const env = { DB, NOTIFICATIONS_HUB: {
    idFromName: (name: string) => name,
    get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
  } } as unknown as Env;
  const user = (await new StorageService(DB).getUserById(owner))!;
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: { put: async () => {} } } });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const fetch = async (path: string, init?: RequestInit) => {
    const request = new Request('https://vault.example.test' + path, init);
    const result = await handleAuthenticatedRoute(request, env, owner, user, new URL(request.url).pathname, request.method);
    assert.ok(result);
    return result;
  };
  const sync = async () => (await loadVaultCoreSyncSnapshot(fetch, owner, { force: true })).ciphers;
  return { fetch, sync, sqlite };
}

async function exportDocument(format: string, mode: string) {
  const args = {
    userEncB64: session.symEncKey, userMacB64: session.symMacKey, folders: [],
    ciphers: [
      { id: 'old', name: await encrypt('Archived'), type: 1, archivedDate: archived, revisionDate: revision,
        login: { password: await encrypt('example') } },
      { id: 'active', name: await encrypt('Active'), type: 2, archivedDate: null, secureNote: { type: 0 } },
      { id: 'trash', name: await encrypt('Deleted'), type: 1, deletedDate: revision },
    ],
  };
  const password = 'file password';
  let json: string;
  if (mode === 'account') {
    json = await buildAccountEncryptedBitwardenJsonString(args);
    if (format === 'NodeWarden JSON') {
      json = await attachNodeWardenEncryptedAttachmentPayload(json, [], session.symEncKey, session.symMacKey);
    }
  } else {
    const plain = await buildPlainBitwardenJsonDocument(args);
    json = JSON.stringify(format === 'NodeWarden JSON' ? buildNodeWardenPlainJsonDocument(plain, []) : plain);
    if (mode === 'password') {
      json = await buildPasswordProtectedBitwardenJsonString({
        plaintextJson: json, password,
        kdf: { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null },
      });
    }
  }
  if (format === 'Bitwarden ZIP') {
    const zipPassword = mode === 'password' ? 'archive password' : '';
    const zip = await encryptZipBytesWithPassword(buildBitwardenZipBytes(json, []), zipPassword);
    assert.equal(zip.encrypted, Boolean(zipPassword));
    json = (await readBitwardenZipPayload(new File([new Uint8Array(zip.bytes)], 'vault.zip'), zipPassword)).jsonText;
  }
  return mode === 'password' ? decryptPasswordProtectedExport(JSON.parse(json), password) : JSON.parse(json);
}

const formats = ['Bitwarden JSON', 'NodeWarden JSON', 'Bitwarden ZIP'];
for (const format of formats) {
  for (const mode of ['plain', 'password', 'account']) {
    test(`${format} (${mode}) round trip preserves archive state and skips deleted items`, async (ctx) => {
      const f = await vault(ctx);
      const document = await exportDocument(format, mode);
      assert.equal(document.items[0].archivedDate, archived);
      assert.equal(document.items[1].archivedDate, undefined);
      const payload = mode === 'account' ? normalizeBitwardenEncryptedAccountImport(document) : normalizeBitwardenImport(document);
      if (mode !== 'account') {
        payload.ciphers = await Promise.all(payload.ciphers.map((item) =>
          buildCipherImportPayload(session, importCipherToDraft(item, null))));
      }
      await importCiphers(f.fetch, payload);
      const items = await f.sync();
      assert.equal(items.length, 2);
      const login = items.find((item) => item.type === 1)!;
      assert.equal(login.archivedDate, archived);
      assert.equal(login.revisionDate, revision);
      assert.equal(await decryptStr(login.login!.password!, enc, mac), 'example');
      assert.equal(items.find((item) => item.type === 2)?.archivedDate, null);
      assert.equal(f.sqlite.prepare('SELECT archived_at FROM ciphers WHERE id = ?').get(login.id)?.archived_at, archived);
      await unarchiveCipher(f.fetch, login.id);
      assert.equal((await f.sync()).find((item) => item.id === login.id)?.archivedDate, null);
    });
  }
}

test('export also reads archivedAt from a legacy snapshot when archivedDate is absent', async () => {
  const legacy = { id: 'legacy', type: 1, name: await encrypt('Legacy'), archivedAt: archived };
  const doc = await buildPlainBitwardenJsonDocument({
    ciphers: [legacy, { ...legacy, archivedDate: null }], folders: [],
    userEncB64: session.symEncKey, userMacB64: session.symMacKey,
  });
  const items = doc.items as Record<string, unknown>[];
  assert.equal(items[0].archivedDate, archived);
  assert.equal(items[1].archivedDate, undefined);
});

test('the import API canonicalizes archive aliases and ignores malformed or cleared dates', async (ctx) => {
  const f = await vault(ctx);
  const name = await encrypt('Example');
  const local = '2023-01-02T11:04:05.6789012+08:00';
  const cases = [
    { archivedDate: local }, { ArchivedDate: local }, { archivedAt: local }, { ArchivedAt: local },
    {}, { archivedDate: '2023-02-29T00:00:00Z' }, { archivedDate: false },
    { archivedDate: null, archivedAt: local }, { archivedDate: 'invalid', ArchivedDate: local },
  ];
  const mapping = await importCiphers(f.fetch, {
    ciphers: cases.map((value) => ({ type: 1, name, ...value })), folders: [], folderRelationships: [],
  }, { returnCipherMap: true });
  const items = await f.sync();
  assert.equal(items.length, cases.length);
  assert.equal(mapping?.length, cases.length);
  for (const { id, index } of mapping!) {
    const item = items.find((candidate) => candidate.id === id)!;
    assert.equal(item.archivedDate, index < 4 ? archived : null);
    assert.ok(!('ArchivedDate' in item || 'ArchivedAt' in item || 'archivedAt' in item));
    const draft = importCipherToDraft(cases[index], null);
    assert.equal(draft.importedDates?.archivedDate, item.archivedDate);
  }
});
