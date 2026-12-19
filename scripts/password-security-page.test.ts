import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { h, isValidElement, render, toChildArray, type ComponentChildren, type ComponentProps, type VNode } from 'preact';
import { act } from 'preact/test-utils';
import PasswordSecurityPage from '../webapp/src/components/PasswordSecurityPage';
import { t } from '../webapp/src/lib/i18n';
import {
  clearPasswordSecurityCache, readPasswordSecurityState, subscribePasswordSecurityState,
} from '../webapp/src/lib/password-security-cache';
import type { Cipher } from '../webapp/src/lib/types';

const account = 'account-a';
const login = (id: string, password: string, reprompt = 0): Cipher => ({
  id, type: 1, decName: 'Login ' + id, login: { decPassword: password }, reprompt,
});
const ordinary = login('ordinary', 'short');
const protectedItem = login('protected', 'private', 1);
type Node = VNode<{ children?: ComponentChildren; href?: string; disabled?: boolean; onClick?: () => void }>;

function* elements(tree: ComponentChildren): Generator<Node> {
  for (const child of toChildArray(tree)) {
    if (!isValidElement(child)) continue;
    yield child as Node;
    yield* elements(child.props.children);
  }
}

function text(tree: ComponentChildren): string {
  return toChildArray(tree).map((child) => isValidElement(child) ? text(child.props.children) : String(child)).join('');
}

function button(tree: ComponentChildren, key: string) {
  return [...elements(tree)].find((node) => node.type === 'button' && text(node) === t(key));
}

function click(node?: Node) {
  assert.ok(node?.props.onClick, 'expected a visible action');
  assert.ok(!node.props.disabled, 'expected an enabled action');
  node.props.onClick();
}

// Drive the page with real Preact hooks and a local, controllable breach service.
function fixture(ctx: TestContext) {
  clearPasswordSecurityCache();
  const service = { calls: 0, respond: async (_signal: AbortSignal) => new Response('') };
  ctx.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    service.calls++;
    return service.respond(init.signal!);
  });
  const original = Object.getOwnPropertyDescriptor(globalThis, 'document');
  Object.defineProperty(globalThis, 'document', { configurable: true, value: new EventTarget() });
  const host = { nodeType: 1, childNodes: [] } as unknown as Element;
  ctx.after(() => {
    render(null, host);
    clearPasswordSecurityCache();
    if (original) Object.defineProperty(globalThis, 'document', original);
    else Reflect.deleteProperty(globalThis, 'document');
  });
  let tree: ComponentChildren;
  function Probe(props: ComponentProps<typeof PasswordSecurityPage>) {
    tree = PasswordSecurityPage(props);
    return null;
  }
  const show = (ciphers: Cipher[], id = account, loading = false) =>
    act(() => render(h(Probe, { account: id, ciphers, loading }), host));
  function row(item: Cipher) {
    const entry = [...elements(tree)].find((node) => node.type === 'article' && text(node).includes(item.decName!));
    assert.ok(entry, 'missing row for ' + item.id);
    return entry;
  }
  function scan(key = 'txt_check_password_security') {
    return act(async () => {
      click(button(tree, key));
      assert.equal(readPasswordSecurityState(account)?.scanning, true);
      await new Promise<void>((resolve) => {
        const unsubscribe = subscribePasswordSecurityState(() => {
          if (readPasswordSecurityState(account)?.scanning) return;
          unsubscribe();
          resolve();
        });
      });
    });
  }
  return { service, show, scan, row, tree: () => tree };
}

for (const status of ['pending', 'weak']) {
  test('reprompt entries are only viewable through the vault link when ' + status, async (ctx) => {
    const view = fixture(ctx);
    const protectedLogin = status === 'pending' ? login('protected', 'Example.0981_Sunshine', 1) : protectedItem;
    const both = [ordinary, protectedLogin];
    await view.show(status === 'pending' ? [ordinary] : both);
    await view.scan();
    if (status === 'pending') await view.show(both);
    const row = view.row(protectedLogin);
    assert.ok(text(row).includes(t(status === 'pending' ? 'txt_password_security_not_checked' : 'txt_password_security_weak_short')));
    assert.ok([...elements(row)].some(({ props }) => props.href === '/vault?cipher=protected'));
    assert.ok(!button(row, 'txt_reveal'));
    assert.ok(!text(row).includes(protectedLogin.login!.decPassword!));
    await act(() => click(button(view.tree(), 'txt_password_security_show_all')));
    assert.ok(text(view.row(ordinary)).includes(ordinary.login!.decPassword!));
    assert.ok(!text(view.row(protectedLogin)).includes(protectedLogin.login!.decPassword!));
    await act(() => click(button(view.tree(), 'txt_password_security_hide_all')));
    assert.ok(!text(view.row(ordinary)).includes(ordinary.login!.decPassword!));
    await act(() => click(button(view.row(ordinary), 'txt_reveal')));
    assert.ok(text(view.row(ordinary)).includes(ordinary.login!.decPassword!));
  });
}

test('no bulk reveal action is offered when every listed entry requires reprompt', async (ctx) => {
  const view = fixture(ctx);
  await view.show([protectedItem]);
  await view.scan();
  assert.ok(view.row(protectedItem));
  assert.ok(!button(view.tree(), 'txt_password_security_show_all'));
});

test('the pending action checks only changes and full recheck still checks the entire vault', async (ctx) => {
  const view = fixture(ctx);
  await view.show([ordinary]);
  assert.equal(view.service.calls, 0);
  await view.scan();
  assert.equal(view.service.calls, 1);
  await view.show([ordinary, login('new', 'Example.0981_Sunshine')]);
  assert.equal(view.service.calls, 1);
  await view.scan('txt_password_security_scan_pending');
  assert.equal(view.service.calls, 2);
  assert.ok(!button(view.tree(), 'txt_password_security_scan_pending'));
  await view.scan('txt_recheck_password_security');
  assert.equal(view.service.calls, 4);
});

test('a same-account refresh preserves results but hides revealed passwords again', async (ctx) => {
  const view = fixture(ctx);
  await view.show([ordinary]);
  await view.scan();
  await act(() => click(button(view.row(ordinary), 'txt_reveal')));
  assert.ok(text(view.row(ordinary)).includes(ordinary.login!.decPassword!));
  await view.show([], account, true);
  assert.ok(!text(view.tree()).includes(ordinary.login!.decPassword!));
  await view.show([{ ...ordinary, revisionDate: '2026-01-02' }]);
  assert.ok(!text(view.row(ordinary)).includes(ordinary.login!.decPassword!));
  assert.ok(button(view.row(ordinary), 'txt_reveal'));
  assert.ok(!button(view.tree(), 'txt_password_security_scan_pending'));
  assert.equal(view.service.calls, 1);
});

test('a failed breach lookup offers a retry and locks both scan buttons while retrying', async (ctx) => {
  const view = fixture(ctx);
  await view.show([ordinary]);
  view.service.respond = async () => new Response(null, { status: 503 });
  await view.scan();
  assert.ok(text(view.tree()).includes(t('txt_password_security_unavailable', { count: 1 })));
  const release = Promise.withResolvers<Response>();
  view.service.respond = () => release.promise;
  const settled = Promise.withResolvers<void>();
  const unsubscribe = subscribePasswordSecurityState(() => {
    if (!readPasswordSecurityState(account)?.scanning) settled.resolve();
  });
  ctx.after(unsubscribe);
  try {
    await act(() => click(button(view.tree(), 'txt_password_security_scan_pending')));
    assert.ok(button(view.tree(), 'txt_password_security_scan_pending')?.props.disabled);
    assert.ok(button(view.tree(), 'txt_checking_password_security')?.props.disabled);
  } finally {
    release.resolve(new Response(''));
  }
  await act(() => settled.promise);
  assert.ok(!button(view.tree(), 'txt_password_security_scan_pending'));
  assert.ok(button(view.tree(), 'txt_recheck_password_security'));
  assert.equal(view.service.calls, 2);
});

test('switching accounts during loading clears old results and cancels queued requests', async (ctx) => {
  const view = fixture(ctx);
  const before = Array.from({ length: 12 }, (_, index) => login(String(index), 'pw-' + index));
  await view.show(before);
  await view.scan();
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const signals: AbortSignal[] = [];
  view.service.respond = async (signal) => {
    signals.push(signal);
    started.resolve();
    await release.promise;
    return new Response('');
  };
  try {
    await act(() => click(button(view.tree(), 'txt_recheck_password_security')));
    await started.promise;
    await view.show([], 'account-b', true);
    assert.equal(readPasswordSecurityState(account), null);
    assert.ok(signals.every((signal) => signal.aborted));
    assert.ok(!button(view.tree(), 'txt_password_security_show_all'));
  } finally {
    release.resolve();
  }
  await view.show([ordinary], 'account-b');
  assert.equal(readPasswordSecurityState('account-b')?.report, null);
  assert.ok(button(view.tree(), 'txt_check_password_security'));
});

test('removing the last eligible login restores the no-password state and disables scanning', async (ctx) => {
  const view = fixture(ctx);
  await view.show([ordinary]);
  await view.scan();
  await view.show([{ ...ordinary, deletedDate: '2026-01-01' }]);
  assert.ok(text(view.tree()).includes(t('txt_password_security_no_login')));
  assert.ok(!text(view.tree()).includes(t('txt_no_password_risks')));
  assert.ok(button(view.tree(), 'txt_check_password_security')?.props.disabled);
});
