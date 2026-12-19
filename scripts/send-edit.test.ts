import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import type { Env } from '../src/types';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { isSendAvailable } from '../src/handlers/sends-shared';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createSend, getSendById, updateSend } from '../webapp/src/lib/api/send';
import { bytesToBase64 } from '../webapp/src/lib/crypto';
import { draftFromSend } from '../webapp/src/lib/send-draft';
import type { Send, SendDraft } from '../webapp/src/lib/types';
import { createTestDatabase } from './test-d1';

const hour = 3600_000;
const fromNow = (days: number) => new Date(Date.now() + days * 24 * hour).toISOString();
const owner = '00000000-0000-4000-8000-000000000001';
const session = {
  email: 'test@example.test',
  symEncKey: bytesToBase64(new Uint8Array(32).fill(1)),
  symMacKey: bytesToBase64(new Uint8Array(32).fill(2)),
};
const draft: SendDraft = {
  type: 'text', name: 'Fixture', notes: '', text: 'Secret', file: null,
  deletionDays: '7', expirationDays: '1', maxAccessCount: '', password: '', disabled: false,
};

function edit(send: Send) {
  return draftFromSend({ ...send, decName: draft.name, decText: draft.text });
}

async function fixture(ctx: TestContext) {
  ctx.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-02-03T06:00:00.123Z') });
  const { sqlite, DB } = createTestDatabase(ctx);
  await ensureStorageSchema(DB);
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,
    security_stamp,role,created_at,updated_at) VALUES (?, 'test@example.test',
    'fixture', 'fixture', 0, 600000, 'fixture', 'admin', ?, ?)`).run(owner, fromNow(0), fromNow(0));
  const storage = new StorageService(DB);
  const user = (await storage.getUserById(owner))!;
  const env = { DB, JWT_SECRET: crypto.randomUUID(), NOTIFICATIONS_HUB: {
    idFromName: (name: string) => name,
    get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
  } } as unknown as Env;
  const updates: Record<string, unknown>[] = [];
  const fetch = async (path: string, init?: RequestInit) => {
    const request = new Request('https://vault.example.test' + path, init);
    if (request.method === 'PUT') updates.push(await request.clone().json() as Record<string, unknown>);
    const res = await handleAuthenticatedRoute(request, env, owner, user, path, request.method);
    assert.ok(res);
    return res;
  };
  const send = await createSend(fetch, session, draft);
  assert.equal(send.deletionDate, fromNow(7));
  assert.equal(send.expirationDate, fromNow(1));
  ctx.mock.timers.tick(18 * hour);
  return { fetch, send, storage, updates };
}

test('editing Send metadata preserves both exact deadlines after part of a day has elapsed', async (ctx) => {
  const { fetch, send, updates } = await fixture(ctx);
  await updateSend(fetch, session, send, { ...draft, id: send.id, name: 'Renamed', disabled: true });
  const saved = await getSendById(fetch, send.id);
  assert.equal(saved.disabled, true);
  assert.equal(saved.expirationDate, send.expirationDate);
  assert.equal(saved.deletionDate, send.deletionDate);
  assert.equal('expirationDate' in updates[0], false);
  assert.equal('deletionDate' in updates[0], false);
});

test('changing one Send deadline or clearing expiration leaves the other deadline intact', async (ctx) => {
  const { fetch, send, updates } = await fixture(ctx);
  const extended = await updateSend(fetch, session, send, { ...edit(send), expirationDays: '3' });
  assert.equal(extended.expirationDate, fromNow(3));
  assert.equal(extended.deletionDate, send.deletionDate);
  assert.equal('deletionDate' in updates[0], false);
  ctx.mock.timers.tick(hour);
  const moved = await updateSend(fetch, session, extended, { ...edit(extended), deletionDays: '4' });
  assert.equal(moved.deletionDate, fromNow(4));
  assert.equal(moved.expirationDate, extended.expirationDate);
  assert.equal('expirationDate' in updates[1], false);
  ctx.mock.timers.tick(hour);
  const cleared = await updateSend(fetch, session, moved, { ...edit(moved), expirationDays: '0' });
  assert.equal(updates[2].expirationDate, null);
  assert.equal(cleared.expirationDate, null);
  assert.equal(cleared.deletionDate, moved.deletionDate);
});

test('editing an expired Send does not restore access when remaining days display as zero', async (ctx) => {
  const { fetch, send, storage } = await fixture(ctx);
  ctx.mock.timers.tick(7 * hour);
  const expired = edit(send);
  assert.equal(expired.expirationDays, '0');
  await updateSend(fetch, session, send, { ...expired, notes: 'Edited' });
  const saved = (await storage.getSend(send.id))!;
  assert.equal(isSendAvailable(saved), false);
  assert.equal(saved.expirationDate, send.expirationDate);
  assert.equal(saved.deletionDate, send.deletionDate);
});

test('deadlines do not move when the Send expires while the editor stays open', async (ctx) => {
  const { fetch, send, storage } = await fixture(ctx);
  const initial = edit(send);
  assert.equal(initial.expirationDays, '1');
  ctx.mock.timers.tick(7 * hour);
  const saved = await updateSend(fetch, session, send, { ...initial, text: 'Changed' });
  assert.equal(saved.expirationDate, send.expirationDate);
  assert.equal(saved.deletionDate, send.deletionDate);
  assert.equal(isSendAvailable((await storage.getSend(send.id))!), false);
});

test('an unrelated edit keeps the expiration set by another client after opening the editor', async (ctx) => {
  const { fetch, send } = await fixture(ctx);
  const initial = edit(send);
  const changed = await updateSend(fetch, session, send, { ...initial, expirationDays: '2' });
  const saved = await updateSend(fetch, session, send, { ...initial, maxAccessCount: '5' });
  assert.equal(saved.maxAccessCount, 5);
  assert.equal(saved.expirationDate, changed.expirationDate);
  assert.equal(saved.deletionDate, send.deletionDate);
});

test('file Send metadata edits preserve a sub-day deletion deadline and no expiration', async (ctx) => {
  const { fetch, send, updates } = await fixture(ctx);
  const deletionDate = fromNow(0.5);
  const response = await fetch('/api/sends/file/v2', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1, fileLength: 80, file: { fileName: send.name }, name: send.name, key: send.key,
      expirationDate: null, deletionDate,
    }),
  });
  assert.equal(response.status, 200);
  const { sendResponse: file } = await response.json() as { sendResponse: Send };
  const saved = await updateSend(fetch, session, file, { ...edit(file), notes: 'Updated' });
  assert.equal(saved.file?.id, file.file?.id);
  assert.equal(saved.deletionDate, deletionDate);
  assert.equal(saved.expirationDate, null);
  assert.equal('expirationDate' in updates[0], false);
  assert.equal('deletionDate' in updates[0], false);
});

test('creating a Send still uses relative days and accepts no expiration', async (ctx) => {
  const { fetch } = await fixture(ctx);
  const created = await createSend(fetch, session, { ...draft, deletionDays: '2', expirationDays: '0' });
  assert.equal(created.deletionDate, fromNow(2));
  assert.equal(created.expirationDate, null);
  await assert.rejects(createSend(fetch, session, { ...draft, deletionDays: '' }), /Deletion days is required/);
  await assert.rejects(updateSend(fetch, session, created, { ...edit(created), deletionDays: '' }), /Deletion days is required/);
});
