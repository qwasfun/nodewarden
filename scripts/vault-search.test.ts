import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { h, isValidElement, render, toChildArray, type ComponentChildren, type ComponentProps } from 'preact';
import { act } from 'preact/test-utils';
import VaultPage from '../webapp/src/components/VaultPage';
import VaultListPanel from '../webapp/src/components/vault/VaultListPanel';
import { draftFromCipher, VAULT_LIST_ROW_HEIGHT } from '../webapp/src/components/vault/vault-page-helpers';
import { hasUnresolvedEncryptedFields, updateCipher } from '../webapp/src/lib/api/vault';
import { bytesToBase64, encryptBw } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import type { Cipher } from '../webapp/src/lib/types';

type Panel = ComponentProps<typeof VaultListPanel>;

function findList(children: ComponentChildren): Panel | undefined {
  for (const child of toChildArray(children)) {
    if (!isValidElement(child)) continue;
    if (child.type === VaultListPanel) return child.props as unknown as Panel;
    const panel = findList(child.props.children);
    if (panel) return panel;
  }
}

// Exercise the page's actual input handlers, filters and list results without mounting a browser DOM.
function vault(ctx: TestContext, initial: Cipher[]) {
  ctx.mock.timers.enable({ apis: ['setTimeout'] });
  const window = Object.assign(new EventTarget(), { location: { search: '' }, setTimeout, clearTimeout, setInterval, clearInterval });
  const host = { nodeType: 1, childNodes: [] } as unknown as Element;
  ctx.after(() => act(() => render(null, host)));
  for (const [key, value] of Object.entries({ window, document: new EventTarget() })) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    ctx.after(() => {
      if (previous) Object.defineProperty(globalThis, key, previous);
      else Reflect.deleteProperty(globalThis, key);
    });
  }
  let list: Panel;
  function Probe({ ciphers }: { ciphers: Cipher[] }) {
    const props: Partial<ComponentProps<typeof VaultPage>> = { ciphers, folders: [] };
    const tree = VaultPage(props as ComponentProps<typeof VaultPage>);
    list = findList(tree)!;
    assert.ok(list);
    return null;
  }
  const refresh = (ciphers: Cipher[]) => act(() => render(h(Probe, { ciphers }), host));
  const ids = () => list.filteredCiphers.map((item) => item.id);
  refresh(initial);
  function search(query: string) {
    act(() => list.onSearchInput(query));
    act(() => ctx.mock.timers.tick(100));
    return ids();
  }
  return { search, refresh, ids, list: () => list };
}

const login: Cipher = {
  id: 'abc-123', type: 1, decName: 'Shop', decNotes: '订单\n年度续费',
  login: { decUsername: 'Alice', uris: [
    { decUri: 'https://first.test' }, { decUri: '' }, { decUri: 'https://backup.test/a+b' }, { decUri: 'androidapp://last' },
  ] },
  fields: [
    { type: 0, decName: 'Region', decValue: 'Oslo' },
    { type: '0', decName: 'Customer', decValue: 'Acme' },
    { type: 'Text', decName: 'Alias', decValue: 'Contoso' },
  ],
};

test('search finds all login URLs, multiline notes and ordinary text field labels and values', (ctx) => {
  const { search } = vault(ctx, [login]);
  for (const word of ['first.test', 'BaCKUp.test/a+b', 'app://last', '续费', 'Region', 'oslo', 'Acme', 'Contoso']) {
    assert.deepEqual(search(word), [login.id], word);
  }
});

test('queries match all words on one item in any order, across fields and whitespace', (ctx) => {
  const { search } = vault(ctx, [login, { id: 'other', type: 2, decName: 'Shop', decNotes: 'Berlin 订单' }]);
  assert.deepEqual(search('  OSLO\t订单  aliCe　backup.TEST   SHOP '), [login.id]);
  assert.deepEqual(search('alice berlin'), []);
  assert.deepEqual(search('订单\nberlin'), ['other']);
  assert.deepEqual(search('  \t  '), [login.id, 'other']);
});

test('single terms still match IDs, usernames and existing bank, license and passport fields', (ctx) => {
  const { search } = vault(ctx, [
    login,
    { id: 'bank', type: 6, bankAccount: { decBankName: 'Ember', decNameOnAccount: 'Lewis', decAccountNumber: 'ACC799' } },
    { id: 'license', type: 7, driversLicense: { decLicenseNumber: 'DL298', decFirstName: 'Lara', decLastName: 'Smith' } },
    { id: 'passport', type: 8, passport: { decPassportNumber: 'PX501', decGivenName: 'Janet', decSurname: 'Jones' } },
  ]);
  for (const [id, terms] of [
    [login.id, ['ABC-123', 'abc123', 'HOP', 'ALicE']], ['bank', ['Ember', 'Lewis', 'ACC799']],
    ['license', ['dl298', 'Lara', 'Smith']], ['passport', ['px501', 'janet', 'Jones']],
  ] as const) {
    for (const word of terms) assert.deepEqual(search(word), [id], word);
  }
});

test('sensitive data and non-text custom fields are not searchable', (ctx) => {
  const { search } = vault(ctx, [{
    ...login,
    login: { decPassword: 'pw-secret', decTotp: 'otp-secret', fido2Credentials: [{ keyValue: 'passkey-secret' }] },
    passwordHistory: [{ decPassword: 'history-secret' }],
    sshKey: { decPrivateKey: 'ssh-secret' }, card: { decNumber: 'card-secret', decCode: 'code-secret' },
    bankAccount: { decPin: 'pin-secret' },
    fields: [1, '1', 'HiDDen', 2, 'Boolean', 3, 'linked', 99, 'unknown'].map((type) => ({ type, decValue: 'custom-secret' })),
  }]);
  assert.deepEqual(search('secret'), []);
});

test('reprompt entries keep their existing summary search without exposing additional detail', (ctx) => {
  const { search } = vault(ctx, [{ ...login, reprompt: 1 }]);
  assert.deepEqual(search('first.test'), [login.id]);
  for (const word of ['backup.test', '订单', 'Oslo']) assert.deepEqual(search(word), [], word);
});

test('search stays within the active sidebar selection and respects sort order', (ctx) => {
  const item = { type: 2, decNotes: 'needle' };
  const view = vault(ctx, [
    { ...item, id: 'a', decName: 'Item 12', favorite: true, folderId: 'work' },
    { ...item, id: 'b', decName: 'Item 3', type: 1 },
    { ...item, id: 'c', archivedDate: '2026-02-01' },
    { ...item, id: 'd', archivedDate: '2026-02-01', deletedDate: '2026-02-02' },
    { id: 'e', type: 2, decName: 'Item 2', folderId: 'work' },
  ]);
  act(() => view.list().onSelectSortMode('name'));
  assert.deepEqual(view.search('needle'), ['b', 'a']);
  act(() => view.list().onChangeFilter({ kind: 'folder', folderId: 'work' }));
  assert.deepEqual(view.ids(), ['a']);
  act(() => view.list().onChangeFilter({ kind: 'type', value: 'login' }));
  assert.deepEqual(view.ids(), ['b']);
  act(() => view.list().onChangeFilter({ kind: 'favorite' }));
  assert.deepEqual(view.ids(), ['a']);
  act(() => view.list().onChangeFilter({ kind: 'archive' }));
  assert.deepEqual(view.ids(), ['c']);
  act(() => view.list().onChangeFilter({ kind: 'trash' }));
  assert.deepEqual(view.ids(), ['d']);
});

test('a search scans beyond visible rows, resets scrolling and waits for composition to finish', (ctx) => {
  const items = Array.from({ length: 150 }, (_, i) => ({ type: 2, id: String(100 + i), decNotes: i === 149 ? '图书' : '' }));
  const view = vault(ctx, items);
  act(() => view.list().onScroll(VAULT_LIST_ROW_HEIGHT * 80));
  assert.ok(view.list().virtualRange.start > 0);
  assert.ok(!view.list().visibleCiphers.includes(items[149]));
  act(() => view.list().onSearchCompositionStart());
  assert.equal(view.search('tu').length, items.length);
  act(() => view.list().onSearchCompositionEnd('图书'));
  act(() => ctx.mock.timers.tick(100));
  assert.deepEqual(view.ids(), ['249']);
  assert.deepEqual(view.list().visibleCiphers, [items[149]]);
  assert.equal(view.list().virtualRange.start, 0);
  act(() => view.list().onClearSearch());
  act(() => ctx.mock.timers.tick(100));
  assert.equal(view.list().totalCipherCount, items.length);
});

test('an active query follows decryption, edits and removal of matching fields', async (ctx) => {
  const enc = new Uint8Array(32).fill(1);
  const mac = new Uint8Array(32).fill(2);
  const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);
  const source: Cipher = {
    id: 'one', type: 1, name: await encrypt('Team'), notes: await encrypt('renewal'),
    login: { uris: [{ uri: await encrypt('https://first.test') }, { uri: await encrypt('https://alternate.test') }] },
    fields: [{ type: 0, name: await encrypt('Region'), value: await encrypt('Canada') }],
  };
  const view = vault(ctx, [source]);
  assert.deepEqual(view.search('canada renewal alternate.test'), []);
  const decrypted = await decryptSingleCipher(source, enc, mac);
  await view.refresh([decrypted]);
  assert.deepEqual(view.ids(), ['one']);
  await view.refresh([{ ...decrypted, fields: [] }]);
  assert.deepEqual(view.ids(), []);
  assert.deepEqual(view.search('alternate.test'), ['one']);
  await view.refresh([]);
  assert.deepEqual(view.ids(), []);
});

test('a legacy single login URI is searchable after decryption and never submitted in plaintext', async (ctx) => {
  const enc = new Uint8Array(32).fill(1);
  const mac = new Uint8Array(32).fill(2);
  const uri = await encryptBw(new TextEncoder().encode('https://legacy.test'), enc, mac);
  const cipher = await decryptSingleCipher({ id: 'legacy-item', type: 1, name: 'Old', login: { uri } }, enc, mac);
  const { search } = vault(ctx, [cipher]);
  assert.deepEqual(search('legacy.test'), [cipher.id]);
  const session = { email: 'test@example.test', symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
  await updateCipher(async (_path, init) => {
    const body = String(init?.body);
    assert.doesNotMatch(body, /legacy\.test|decUri/);
    assert.equal(JSON.parse(body).login.uri, uri);
    return Response.json({ id: cipher.id });
  }, session, cipher, draftFromCipher(cipher));
});

test('unreadable legacy URI metadata stays out of search without blocking unrelated edits', async (ctx) => {
  const enc = new Uint8Array(32).fill(1);
  const mac = new Uint8Array(32).fill(2);
  const uri = '2.YWJj|YXNk|YXNk';
  const cipher = await decryptSingleCipher({ id: 'old', type: 1, name: 'Old', login: { uri } }, enc, mac);
  const { search } = vault(ctx, [cipher]);
  assert.deepEqual(search(uri), []);
  assert.equal(hasUnresolvedEncryptedFields(cipher), false);
  const session = { email: 'test@example.test', symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
  await updateCipher(async (_path, init) => {
    assert.equal(JSON.parse(String(init?.body)).login.uri, uri);
    return Response.json({ id: cipher.id });
  }, session, cipher, { ...draftFromCipher(cipher), name: 'Updated' });
});
