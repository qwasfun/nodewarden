import { deriveLoginHashLocally, unlockVaultKey } from '@/lib/api/auth';
import { accountKdf, type PreloginKdfConfig } from '@/lib/account-kdf';
import type { Profile, SessionState } from '@/lib/types';

const OFFLINE_UNLOCK_KEY = 'nodewarden.web.offline-unlock.v1';

interface OfflineUnlockRecord {
  version: 1;
  email: string;
  profile: Profile;
  profileKey: string;
  kdf: PreloginKdfConfig;
  savedAt: number;
}

function normalizeEmail(email: string | null | undefined): string {
  return String(email || '').trim().toLowerCase();
}

function stripOfflineProfile(profile: Profile): Profile {
  return {
    ...profile,
    email: normalizeEmail(profile.email),
    key: '',
    privateKey: null,
  };
}

function parseRecord(raw: string | null): OfflineUnlockRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<OfflineUnlockRecord> & { kdfIterations?: number };
    const email = normalizeEmail(parsed.email);
    const profileKey = String(parsed.profileKey || '').trim();
    if (parsed.version !== 1 || !email || !profileKey) {
      return null;
    }
    const profile = parsed.profile && typeof parsed.profile === 'object'
      ? stripOfflineProfile(parsed.profile as Profile)
      : {
          id: '',
          email,
          name: email,
          key: '',
          privateKey: null,
          role: 'user' as const,
        };
    return {
      version: 1,
      email,
      profile,
      profileKey,
      // Older v1 records carried only the PBKDF2 iteration count.
      kdf: parsed.kdf === undefined
        ? accountKdf(0, parsed.kdfIterations)
        : accountKdf(parsed.kdf.kdfType, parsed.kdf.kdfIterations, parsed.kdf.kdfMemory, parsed.kdf.kdfParallelism),
      savedAt: Number(parsed.savedAt || 0) || 0,
    };
  } catch {
    return null;
  }
}

function readRecord(): OfflineUnlockRecord | null {
  if (typeof localStorage === 'undefined') return null;
  return parseRecord(localStorage.getItem(OFFLINE_UNLOCK_KEY));
}

export function hasOfflineUnlockRecord(email?: string | null): boolean {
  const record = readRecord();
  if (!record) return false;
  const normalized = normalizeEmail(email);
  return !normalized || record.email === normalized;
}

export function loadOfflineProfileSnapshot(email?: string | null): Profile | null {
  const record = readRecord();
  if (!record) return null;
  const normalized = normalizeEmail(email);
  if (normalized && record.email !== normalized) return null;
  return stripOfflineProfile(record.profile);
}

export function saveOfflineUnlockRecord(args: {
  email: string;
  profile: Profile;
  profileKey: string;
  kdf: PreloginKdfConfig;
}): void {
  if (typeof localStorage === 'undefined') return;
  const email = normalizeEmail(args.email || args.profile.email);
  const profileKey = String(args.profileKey || '').trim();
  if (!email || !profileKey) return;
  const record: OfflineUnlockRecord = {
    version: 1,
    email,
    profile: stripOfflineProfile({ ...args.profile, email }),
    profileKey,
    kdf: args.kdf,
    savedAt: Date.now(),
  };
  localStorage.setItem(OFFLINE_UNLOCK_KEY, JSON.stringify(record));
}

export function clearOfflineUnlockRecord(): void {
  try {
    localStorage.removeItem(OFFLINE_UNLOCK_KEY);
  } catch {
    // Ignore storage failures during logout cleanup.
  }
}

export async function unlockOfflineVault(
  session: SessionState,
  profile: Profile | null,
  password: string
): Promise<{ session: SessionState; profile: Profile }> {
  const record = readRecord();
  const email = normalizeEmail(profile?.email || session.email);
  if (!record || record.email !== email) {
    throw new Error('Offline unlock is not available on this device.');
  }
  const derived = await deriveLoginHashLocally(record.email, password, record.kdf);
  return unlockOfflineVaultWithMasterKey(session, profile, derived.masterKey);
}

export async function unlockOfflineVaultWithMasterKey(
  session: SessionState,
  profile: Profile | null,
  masterKey: Uint8Array
): Promise<{ session: SessionState; profile: Profile }> {
  const record = readRecord();
  const email = normalizeEmail(profile?.email || session.email);
  if (!record || record.email !== email) {
    throw new Error('Offline unlock is not available on this device.');
  }
  const keys = await unlockVaultKey(record.profileKey, masterKey);
  const { accessToken: _accessToken, refreshToken: _refreshToken, ...offlineSession } = session;
  return {
    session: {
      ...offlineSession,
      email: record.email,
      ...keys,
    },
    profile: {
      ...stripOfflineProfile(record.profile),
      key: record.profileKey,
    },
  };
}
