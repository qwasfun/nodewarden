import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { type TestContext } from 'node:test';
import {
  clearPasswordSecurityCache, getPasswordSecurityState, readPasswordSecurityState,
  startPasswordSecurityScan, subscribePasswordSecurityState,
} from '../webapp/src/lib/password-security-cache';
import type { Cipher } from '../webapp/src/lib/types';

const account = 'fixture-account';
const exposed = 'Example!2026_Sunlight';
const safe = 'Another.12_Track-Example';
const changed = 'Compass_4-Cabin-Star';
const login = (id: string, password: string, username = ''): Cipher => ({
  id, type: 1, login: { decPassword: password, decUsername: username },
});
const digest = (value: string) => createHash('sha1').update(value).digest('hex').toUpperCase();

function breachService(ctx: TestContext) {
  clearPasswordSecurityCache();
  ctx.after(clearPasswordSecurityCache);
  const requests: string[] = [];
  const unavailable = new Set<string>();
  ctx.mock.method(globalThis, 'fetch', async (input: string, init: RequestInit) => {
    assert.match(input, /^https:\/\/api\.pwnedpasswords\.com\/range\/[A-F0-9]{5}$/);
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    const prefix = input.slice(-5);
    requests.push(prefix);
    if (unavailable.has(prefix)) return new Response(null, { status: 503 });
    return new Response(digest(exposed).startsWith(prefix) ? digest(exposed).slice(5) + ':8\r\n' : '');
  });
  return { requests, unavailable };
}

test('an edit retains unchanged results, recomputes reuse, and checks only pending passwords on request', async (ctx) => {
  const { requests } = breachService(ctx);
  const before = [login('a', exposed), login('b', exposed), login('c', safe)];
  assert.equal(getPasswordSecurityState(account, before).report, null);
  assert.equal(requests.length, 0);
  await startPasswordSecurityScan(account, before);
  const initial = readPasswordSecurityState(account)!;
  assert.equal(initial.report?.reusedCount, 2);
  assert.equal(initial.report.exposedCount, 2);
  assert.equal(requests.length, 2);

  const after = [login('b', changed), login('a', exposed), login('c', safe)];
  const next = getPasswordSecurityState(account, after);
  assert.equal(next.scannedAt, initial.scannedAt);
  assert.equal(next.report?.exposedCount, 1);
  assert.equal(next.report.reusedCount, 0);
  assert.equal(next.report.checkedCount, 2);
  assert.equal(next.report.pendingCount, 1);
  assert.equal(next.report.items.find((item) => item.cipherId === 'b')?.pending, true);
  assert.equal(next.report.items.find((item) => item.cipherId === 'a')?.exposedCount, 8);
  assert.equal(requests.length, 2);

  await startPasswordSecurityScan(account, after, 'pending');
  assert.deepEqual(requests.slice(2), [digest(changed).slice(0, 5)]);
  const current = readPasswordSecurityState(account)!.report!;
  assert.equal(current.checkedCount, 3);
  assert.equal(current.pendingCount, 0);
  assert.deepEqual(current.items.map((item) => item.cipherId), ['a']);
});

test('edits unrelated to the password retain results and username changes update weakness locally', async (ctx) => {
  const { requests } = breachService(ctx);
  const ciphers = [login('a', safe)];
  await startPasswordSecurityScan(account, ciphers);
  const first = readPasswordSecurityState(account)!;
  assert.equal(first.report?.items.length, 0);
  const renamed = [{ ...login('a', safe), revisionDate: '2026-01-02T00:00:00Z', decName: 'Renamed' }];
  assert.equal(getPasswordSecurityState(account, renamed).report?.pendingCount, 0);
  const updated = getPasswordSecurityState(account, [login('a', safe, 'track@example.test')]);
  assert.equal(updated.report?.weakCount, 1);
  assert.equal(updated.report.checkedCount, 1);
  await startPasswordSecurityScan(account, renamed, 'pending');
  assert.equal(requests.length, 1);
  assert.equal(readPasswordSecurityState(account)?.report?.weakCount, 0);
  await startPasswordSecurityScan(account, renamed);
  assert.equal(requests.length, 2);
});

test('additions and removals update every reuse group, drop obsolete results and skip ineligible records', async (ctx) => {
  const { requests } = breachService(ctx);
  const before = [login('a', safe), login('b', changed)];
  await startPasswordSecurityScan(account, before);
  const next = [...before, login('c', safe), login('d', changed), login('e', 'short'), login('f', 'short'),
    { ...login('deleted', exposed), deletedDate: '2026-01-01' }, { ...login('deletedAt', exposed), deletedAt: '2026-01-01' },
    { ...login('note', exposed), type: 2 }, login('empty', '')];
  const report = getPasswordSecurityState(account, next).report!;
  assert.equal(report.eligibleCount, 6);
  assert.equal(report.reusedCount, 6);
  assert.equal(report.pendingCount, 2);
  assert.equal(report.weakCount, 2);
  assert.equal(requests.length, 2);
  await startPasswordSecurityScan(account, next, 'pending');
  assert.equal(requests.length, 3);
  const reduced = getPasswordSecurityState(account, [login('a', changed), login('e', 'short')]).report!;
  assert.equal(reduced.reusedCount, 0);
  assert.deepEqual(reduced.items.map((item) => item.cipherId), ['e']);
  const restored = getPasswordSecurityState(account, [login('a', safe)]).report!;
  assert.equal(restored.pendingCount, 1);
  assert.equal(restored.checkedCount, 0);
});

test('service failures stay distinct from new passwords and can be retried without repeating successful checks', async (ctx) => {
  const { requests, unavailable } = breachService(ctx);
  unavailable.add(digest(exposed).slice(0, 5));
  const before = [login('a', exposed), login('b', safe)];
  await startPasswordSecurityScan(account, before);
  const updated = [...before, login('c', changed)];
  const report = getPasswordSecurityState(account, updated).report!;
  assert.equal(report.unavailableCount, 1);
  assert.equal(report.pendingCount, 1);
  assert.equal(report.items.find((item) => item.cipherId === 'a')?.pending, false);
  unavailable.clear();
  const progress: number[] = [];
  const unsubscribe = subscribePasswordSecurityState(() => {
    const view = readPasswordSecurityState(account);
    if (view?.scanning) progress.push(view.progress.checked);
  });
  ctx.after(unsubscribe);
  await startPasswordSecurityScan(account, updated, 'pending');
  assert.deepEqual(progress, [0, 1, 2]);
  assert.deepEqual(requests.slice(2).sort(), [digest(exposed).slice(0, 5), digest(changed).slice(0, 5)].sort());
  const after = readPasswordSecurityState(account)!.report!;
  assert.equal(after.unavailableCount, 0);
  assert.equal(after.exposedCount, 1);
  assert.equal(after.pendingCount, 0);
});

test('locking or changing accounts clears results, and public state contains no secrets or service hashes', async (ctx) => {
  breachService(ctx);
  const vault = [login('a', exposed)];
  await startPasswordSecurityScan(account, vault);
  const serialized = JSON.stringify(readPasswordSecurityState(account));
  for (const secret of [exposed, digest(exposed)]) assert.ok(!serialized.includes(secret));
  assert.equal(getPasswordSecurityState('another account', vault).report, null);
  assert.equal(readPasswordSecurityState(account), null);
  await startPasswordSecurityScan(account, vault);
  clearPasswordSecurityCache();
  assert.equal(readPasswordSecurityState(account), null);
  assert.equal(getPasswordSecurityState(account, vault).report, null);
});

test('an in-flight response cannot overwrite a changed password or resurrect a cleared report', async (ctx) => {
  const service = breachService(ctx);
  const before = [login('a', exposed), login('b', safe)];
  await startPasswordSecurityScan(account, before);
  assert.equal(service.requests.length, 2);
  for (const action of ['edit', 'clear']) {
    const started = Promise.withResolvers<void>();
    const response = Promise.withResolvers<Response>();
    ctx.mock.method(globalThis, 'fetch', async () => {
      started.resolve();
      return response.promise;
    });
    const pending = startPasswordSecurityScan(account, before);
    await started.promise;
    if (action === 'edit') getPasswordSecurityState(account, [login('a', changed), login('b', safe)]);
    else clearPasswordSecurityCache();
    response.resolve(new Response(''));
    await pending;
    const current = readPasswordSecurityState(account);
    if (action === 'edit') {
      assert.equal(current?.report?.pendingCount, 1);
      assert.equal(current.scanning, false);
      assert.equal(current.report.items[0].cipherId, 'a');
    } else assert.equal(current, null);
  }
});

test('an unavailable full refresh keeps a known exposure visible until it can be rechecked', async (ctx) => {
  const { unavailable, requests } = breachService(ctx);
  const vault = [login('a', exposed), login('b', safe)];
  await startPasswordSecurityScan(account, vault);
  unavailable.add(digest(exposed).slice(0, 5));
  await startPasswordSecurityScan(account, vault);
  const report = readPasswordSecurityState(account)!.report!;
  assert.equal(report.exposedCount, 1);
  assert.equal(report.items[0].exposedCount, 8);
  assert.equal(report.unavailableCount, 1);
  assert.equal(report.checkedCount, 1);
  unavailable.clear();
  await startPasswordSecurityScan(account, vault, 'pending');
  assert.equal(requests.length, 5);
  assert.equal(readPasswordSecurityState(account)!.report!.unavailableCount, 0);
});

test('removing the last login clears the last scan time and drops the old report', async (ctx) => {
  breachService(ctx);
  const vault = [login('a', exposed)];
  await startPasswordSecurityScan(account, vault);
  const empty = getPasswordSecurityState(account, []);
  assert.equal(empty.report, null);
  assert.equal(empty.scannedAt, null);
  assert.equal(getPasswordSecurityState(account, vault).report, null);
});
