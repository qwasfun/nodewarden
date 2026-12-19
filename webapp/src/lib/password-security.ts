import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { Cipher } from '@/lib/types';

const PWNED_PASSWORDS_RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const MAX_CONCURRENT_BREACH_CHECKS = 5;
const COMMON_PASSWORDS = new Set([
  'password', 'password1', '123456', '12345678', '123456789', 'qwerty', 'abc123', 'letmein', 'welcome', 'iloveyou', 'admin', 'changeme',
]);

export interface PasswordBreachResult {
  count: number | null;
  available: boolean;
}

export interface PasswordSecurityItem {
  cipherId: string;
  exposedCount: number | null;
  pending: boolean;
  unavailable: boolean;
  reusedCount: number;
  weak: boolean;
}

export interface PasswordSecurityReport {
  eligibleCount: number;
  checkedCount: number;
  exposedCount: number;
  reusedCount: number;
  weakCount: number;
  unavailableCount: number;
  pendingCount: number;
  items: PasswordSecurityItem[];
}

export type PasswordCandidate = {
  cipherId: string;
  group: string;
  weak: boolean;
};

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function isAbortError(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'name' in error && (error as { name?: string }).name === 'AbortError';
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const error = new Error('The operation was aborted.');
    error.name = 'AbortError';
    throw error;
  }
}

export async function sha1Password(password: string): Promise<string> {
  const input = new TextEncoder().encode(password);
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-1', input)));
}

function parseRangeResponse(text: string, suffix: string): number {
  for (const line of text.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator !== 35) continue;
    if (line.slice(0, separator).toUpperCase() !== suffix) continue;
    const count = Number.parseInt(line.slice(separator + 1), 10);
    return Number.isSafeInteger(count) && count > 0 ? count : 0;
  }
  return 0;
}

export async function checkPasswordHashLeaked(
  hash: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<number> {
  if (!/^[A-F0-9]{40}$/.test(hash)) throw new Error('Password hash is invalid.');
  throwIfAborted(signal);
  const controller = new AbortController();
  const timeout = globalThis.setTimeout(() => controller.abort(), 12_000);
  const onExternalAbort = () => controller.abort();
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) controller.abort();
  try {
    const response = await fetchImpl(`${PWNED_PASSWORDS_RANGE_URL}${hash.slice(0, 5)}`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`Pwned Passwords returned ${response.status}.`);
    return parseRangeResponse(await response.text(), hash.slice(5));
  } catch (error) {
    // External cancel (leave page / re-scan) must stay distinguishable from timeout/network failures.
    if (signal?.aborted) {
      const abortError = new Error('The operation was aborted.');
      abortError.name = 'AbortError';
      throw abortError;
    }
    if (isAbortError(error)) throw new Error('Pwned Passwords request timed out.');
    throw error;
  } finally {
    globalThis.clearTimeout(timeout);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function checkPasswordLeaked(
  password: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordBreachResult> {
  if (!password) return { count: 0, available: true };
  try {
    return { count: await checkPasswordHashLeaked(await sha1Password(password), fetchImpl, signal), available: true };
  } catch (error) {
    if (isAbortError(error) || signal?.aborted) throw error;
    return { count: null, available: false };
  }
}

function hasSimpleSequence(value: string): boolean {
  const normalized = value.toLowerCase();
  return ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'zyxwvutsrqponmlkjihgfedcba', 'qwertyuiop', 'poiuytrewq']
    .some((sequence) => sequence.includes(normalized) || normalized.includes(sequence.slice(0, 5)));
}

export function isWeakPassword(password: string, username: string = ''): boolean {
  const normalized = password.toLowerCase();
  const compactUsername = username.split('@')[0]?.trim().toLowerCase() || '';
  if (COMMON_PASSWORDS.has(normalized) || password.length < 10) return true;
  if (/^(.)\1+$/.test(password) || hasSimpleSequence(password)) return true;
  if (compactUsername.length >= 3 && normalized.includes(compactUsername)) return true;
  const classes = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length;
  return password.length < 14 && classes < 3;
}

export function isEligibleCipher(cipher: Cipher): boolean {
  return Number(cipher.type) === 1 && !cipher.deletedDate && !(cipher as { deletedAt?: string | null }).deletedAt && !!cipher.login?.decPassword;
}

async function mapWithConcurrency<T, R>(
  values: T[],
  limit: number,
  worker: (value: T) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;
  const run = async () => {
    while (true) {
      throwIfAborted(signal);
      const index = nextIndex;
      nextIndex += 1;
      if (index >= values.length) return;
      results[index] = await worker(values[index]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, values.length) }, run));
  return results;
}

// A random key per unlocked session makes the in-memory equality tags local to
// this cache. Neither plaintext nor the breach service's hash is kept in it.
export function passwordCandidates(ciphers: Cipher[], key: Uint8Array): PasswordCandidate[] {
  const encoder = new TextEncoder();
  return ciphers.filter(isEligibleCipher).map((cipher) => {
    const password = cipher.login!.decPassword!;
    return {
      cipherId: cipher.id,
      group: bytesToHex(hmac(sha256, key, encoder.encode(password))),
      weak: isWeakPassword(password, cipher.login?.decUsername),
    };
  });
}

export function passwordReport(
  candidates: PasswordCandidate[],
  results: ReadonlyMap<string, PasswordBreachResult>,
): PasswordSecurityReport {
  const frequency = new Map<string, number>();
  for (const { group } of candidates) frequency.set(group, (frequency.get(group) || 0) + 1);
  const entries = candidates.map(({ cipherId, group, weak }) => ({
    cipherId, weak,
    exposedCount: results.get(group)?.count ?? null,
    pending: !results.has(group),
    unavailable: results.get(group)?.available === false,
    reusedCount: frequency.get(group)!,
  }));
  const pendingCount = entries.filter((item) => item.pending).length;
  const unavailableCount = entries.filter((item) => item.unavailable).length;
  const items = entries.filter((item) => item.exposedCount !== 0 || item.reusedCount > 1 || item.weak)
    .sort((a, b) => (Number(b.exposedCount || 0) - Number(a.exposedCount || 0)) || (b.reusedCount - a.reusedCount) || Number(b.weak) - Number(a.weak) || a.cipherId.localeCompare(b.cipherId));

  return {
    eligibleCount: entries.length,
    checkedCount: entries.length - pendingCount - unavailableCount,
    exposedCount: entries.filter((item) => (item.exposedCount || 0) > 0).length,
    reusedCount: entries.filter((item) => item.reusedCount > 1).length,
    weakCount: entries.filter((item) => item.weak).length,
    unavailableCount,
    pendingCount,
    items,
  };
}

export async function checkPasswordGroups(
  ciphers: Cipher[],
  candidates: PasswordCandidate[],
  onProgress?: (checked: number, total: number) => void,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<Map<string, PasswordBreachResult>> {
  throwIfAborted(signal);
  const groups = new Map<string, { id: string; size: number }>();
  for (const { group, cipherId } of candidates) {
    const entry = groups.get(group);
    if (entry) entry.size++;
    else groups.set(group, { id: cipherId, size: 1 });
  }
  const byId = new Map(ciphers.map((cipher) => [cipher.id, cipher]));
  const results = new Map<string, PasswordBreachResult>();
  let checked = 0;
  await mapWithConcurrency([...groups], MAX_CONCURRENT_BREACH_CHECKS, async ([group, entry]) => {
    const password = byId.get(entry.id)!.login!.decPassword!;
    const result = await checkPasswordLeaked(password, fetchImpl, signal);
    throwIfAborted(signal);
    results.set(group, result);
    checked += entry.size;
    onProgress?.(checked, candidates.length);
  }, signal);
  throwIfAborted(signal);
  return results;
}

export async function inspectVaultPasswordSecurity(
  ciphers: Cipher[],
  onProgress?: (checked: number, total: number) => void,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordSecurityReport> {
  throwIfAborted(signal);
  const candidates = passwordCandidates(ciphers, crypto.getRandomValues(new Uint8Array(32)));
  return passwordReport(candidates, await checkPasswordGroups(ciphers, candidates, onProgress, fetchImpl, signal));
}
