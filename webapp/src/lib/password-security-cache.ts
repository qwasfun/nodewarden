import {
  checkPasswordGroups, passwordCandidates, passwordReport,
  type PasswordBreachResult, type PasswordCandidate, type PasswordSecurityReport,
} from '@/lib/password-security';
import type { Cipher } from '@/lib/types';

export interface PasswordSecurityState {
  report: PasswordSecurityReport | null;
  scannedAt: number | null;
  scanning: boolean;
  progress: { checked: number; total: number };
  scanError: boolean;
}

interface SecurityCache {
  account: string;
  key: Uint8Array;
  candidates: PasswordCandidate[];
  results: Map<string, PasswordBreachResult>;
  controller: AbortController | null;
  view: PasswordSecurityState;
}

let cache: SecurityCache | null = null;
const listeners = new Set<() => void>();

function notify(): void {
  listeners.forEach((listener) => listener());
}

function reset(): void {
  cache?.controller?.abort();
  cache?.key.fill(0);
  cache = null;
}

function reconcile(account: string, ciphers: Cipher[] | null, start = false): SecurityCache {
  if (cache?.account !== account) {
    reset();
    cache = {
      account, key: crypto.getRandomValues(new Uint8Array(32)), candidates: [], results: new Map(), controller: null,
      view: { report: null, scannedAt: null, scanning: false, progress: { checked: 0, total: 0 }, scanError: false },
    };
  }
  // A loading placeholder must not evict a valid report for this account.
  if (!ciphers || (!start && !cache.view.report && !cache.controller)) return cache;
  const next = passwordCandidates(ciphers, cache.key);
  const previous = new Map(cache.candidates.map((candidate) => [candidate.cipherId, candidate]));
  if (previous.size === next.length && next.every(({ cipherId, group, weak }) => {
    const old = previous.get(cipherId);
    return old?.group === group && old.weak === weak;
  })) return cache;

  cache.controller?.abort();
  cache.controller = null;
  cache.candidates = next;
  const retained = new Set(next.map((candidate) => candidate.group));
  for (const group of cache.results.keys()) {
    if (!retained.has(group)) cache.results.delete(group);
  }
  cache.view = {
    ...cache.view, scanning: false, scanError: false,
    report: next.length && cache.view.report ? passwordReport(next, cache.results) : null,
    scannedAt: next.length ? cache.view.scannedAt : null,
    progress: { checked: 0, total: 0 },
  };
  return cache;
}

export function getPasswordSecurityState(account: string, ciphers: Cipher[] | null): PasswordSecurityState {
  return reconcile(account, ciphers).view;
}

export function readPasswordSecurityState(account: string): PasswordSecurityState | null {
  return cache?.account === account ? cache.view : null;
}

export function subscribePasswordSecurityState(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export async function startPasswordSecurityScan(
  account: string,
  ciphers: Cipher[],
  mode: 'all' | 'pending' = 'all',
): Promise<void> {
  const current = reconcile(account, ciphers, true);
  const targets = mode === 'all' ? current.candidates
    : current.candidates.filter(({ group }) => !current.results.get(group)?.available);
  if (!targets.length) return;
  current.controller?.abort();
  const controller = new AbortController();
  current.controller = controller;
  current.view = { ...current.view, scanning: true, progress: { checked: 0, total: targets.length }, scanError: false };
  notify();
  const progressStep = Math.max(1, Math.ceil(targets.length / 100));
  try {
    const results = await checkPasswordGroups(ciphers, targets, (checked, total) => {
      if (controller.signal.aborted || (checked < total && checked - current.view.progress.checked < progressStep)) return;
      current.view = { ...current.view, progress: { checked, total } };
      notify();
    }, fetch, controller.signal);
    if (controller.signal.aborted) return;
    for (const [group, result] of results) {
      // A service outage cannot establish that a known exposure has gone away.
      const previousCount = current.results.get(group)?.count;
      current.results.set(group, !result.available && previousCount
        ? { count: previousCount, available: false }
        : result);
    }
    current.view = { ...current.view, report: passwordReport(current.candidates, current.results), scannedAt: Date.now() };
  } catch {
    if (!controller.signal.aborted) current.view = { ...current.view, scanError: true };
  } finally {
    if (!controller.signal.aborted) {
      current.controller = null;
      current.view = { ...current.view, scanning: false };
      notify();
    }
  }
}

export function clearPasswordSecurityCache(): void {
  reset();
  notify();
}
