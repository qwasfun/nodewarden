import type { Cipher, Folder, Send } from '../types';
import { getVaultRevisionDate } from './auth';
import { clearCachedVaultCoreSnapshot, loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot, type VaultCoreSnapshot } from '../vault-cache';
import { parseJson, type AuthedFetch } from './shared';

interface VaultSyncResponse {
  ciphers?: Cipher[];
  folders?: Folder[];
  sends?: Send[];
}

const pendingVaultCoreRequests = new Map<string, { force: boolean; promise: Promise<VaultCoreSnapshot> }>();
const memoryVaultCoreCache = new Map<string, { revisionStamp: number; snapshot: VaultCoreSnapshot }>();

function normalizeCachedSnapshot(snapshot: Partial<VaultCoreSnapshot> | null | undefined): VaultCoreSnapshot {
  return {
    ciphers: Array.isArray(snapshot?.ciphers) ? snapshot.ciphers : [],
    folders: Array.isArray(snapshot?.folders) ? snapshot.folders : [],
    sends: Array.isArray(snapshot?.sends) ? snapshot.sends : [],
  };
}

export async function getCachedVaultCoreSnapshot(cacheKey: string): Promise<VaultCoreSnapshot | null> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return null;
  const memory = memoryVaultCoreCache.get(normalizedKey);
  if (memory) return memory.snapshot;
  const cached = await loadCachedVaultCoreSnapshot(normalizedKey);
  const newer = memoryVaultCoreCache.get(normalizedKey);
  if (newer) return newer.snapshot;
  if (!cached?.snapshot) return null;
  const snapshot = normalizeCachedSnapshot(cached.snapshot);
  memoryVaultCoreCache.set(normalizedKey, {
    revisionStamp: cached.syncRevision ?? 0,
    snapshot,
  });
  return snapshot;
}

export async function invalidateVaultCoreSyncSnapshot(cacheKey: string): Promise<void> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return;
  pendingVaultCoreRequests.delete(normalizedKey);
  memoryVaultCoreCache.delete(normalizedKey);
  await clearCachedVaultCoreSnapshot(normalizedKey);
}

export async function saveVaultCoreSyncSnapshot(
  cacheKey: string,
  snapshot: VaultCoreSnapshot
): Promise<void> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return;

  const normalizedSnapshot = normalizeCachedSnapshot(snapshot);
  // A local edit or a single notification only patches part of the vault.
  // Keep it available offline, but never let it satisfy a revision check.
  pendingVaultCoreRequests.delete(normalizedKey);
  memoryVaultCoreCache.set(normalizedKey, {
    revisionStamp: 0,
    snapshot: normalizedSnapshot,
  });
  await saveCachedVaultCoreSnapshot(normalizedKey, 0, normalizedSnapshot);
}

export async function loadVaultCoreSyncSnapshot(
  authedFetch: AuthedFetch,
  cacheKey: string,
  { force = false }: { force?: boolean } = {}
): Promise<VaultCoreSnapshot> {
  const key = String(cacheKey || '').trim();
  if (!key) {
    if (force) throw new Error('Missing vault cache key');
    return { ciphers: [], folders: [], sends: [] };
  }

  // A manual refresh must not join a background check that may return offline data.
  const existing = pendingVaultCoreRequests.get(key);
  if (existing && (!force || existing.force)) return existing.promise;

  const request = async (): Promise<VaultCoreSnapshot> => {
    try {
      let revisionStamp = 0;
      if (!force) {
        await getCachedVaultCoreSnapshot(key);
        revisionStamp = await getVaultRevisionDate(authedFetch);
        if (pendingVaultCoreRequests.get(key) !== pending) throw new Error('Vault changed during sync');
        const cached = memoryVaultCoreCache.get(key);
        if (cached?.revisionStamp === revisionStamp) return cached.snapshot;
      }

      const resp = await authedFetch('/api/sync', {
        cache: 'no-store',
        headers: force ? { 'Cache-Control': 'no-cache', Pragma: 'no-cache' } : undefined,
      });
      if (!resp.ok) throw new Error('Failed to load vault');
      const body = await parseJson<VaultSyncResponse>(resp);
      if (!Array.isArray(body?.ciphers) || !Array.isArray(body.folders) || !Array.isArray(body.sends)) {
        throw new Error('Invalid vault sync response');
      }
      if (pendingVaultCoreRequests.get(key) !== pending) throw new Error('Vault changed during sync');
      const snapshot = { ciphers: body.ciphers, folders: body.folders, sends: body.sends };
      const responseStamp = Date.parse(resp.headers.get('X-NodeWarden-Revision-Date') || '');
      if (Number.isFinite(responseStamp) && responseStamp > 0) revisionStamp = responseStamp;
      memoryVaultCoreCache.set(key, { revisionStamp, snapshot });
      void saveCachedVaultCoreSnapshot(key, revisionStamp, snapshot);
      return snapshot;
    } catch (error) {
      if (!force) {
        const newer = pendingVaultCoreRequests.get(key);
        if (newer && newer !== pending) return newer.promise;
        const cached = memoryVaultCoreCache.get(key);
        if (cached) return cached.snapshot;
      }
      throw error;
    }
  };

  const pending = { force, promise: Promise.resolve().then(request) };
  pendingVaultCoreRequests.set(key, pending);
  try {
    return await pending.promise;
  } finally {
    if (pendingVaultCoreRequests.get(key) === pending) pendingVaultCoreRequests.delete(key);
  }
}
