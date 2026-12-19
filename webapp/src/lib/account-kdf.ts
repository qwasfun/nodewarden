import { t } from './i18n';

export type PreloginKdfConfig =
  | { kdfType: 0; kdfIterations: number; kdfMemory: null; kdfParallelism: null }
  | { kdfType: 1; kdfIterations: number; kdfMemory: number; kdfParallelism: number };

function inRange(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}

// Validate both server responses and persisted settings before allocating memory.
// Never clamp an account's parameters: that would produce a different key.
export function accountKdf(
  type: unknown, iterations: unknown, memory?: unknown, parallelism?: unknown
): PreloginKdfConfig {
  if (type === 0 && inRange(iterations, 1, 10_000_000)) {
    return { kdfType: 0, kdfIterations: iterations, kdfMemory: null, kdfParallelism: null };
  }
  if (type === 1 && inRange(iterations, 2, 10) && inRange(memory, 16, 1024) && inRange(parallelism, 1, 16)) {
    return { kdfType: 1, kdfIterations: iterations, kdfMemory: memory, kdfParallelism: parallelism };
  }
  throw new Error(t('txt_account_kdf_invalid'));
}

export function preloginKdf(data: Record<string, unknown> | null, fallbackIterations: number): PreloginKdfConfig {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(t('txt_account_kdf_invalid'));
  if (data.kdf === undefined && (data.kdfSettings || data.KdfSettings)) {
    const nested = (data.kdfSettings ?? data.KdfSettings) as Record<string, unknown>;
    return accountKdf(
      nested.kdfType ?? nested.KdfType, nested.iterations ?? nested.Iterations,
      nested.memory ?? nested.Memory, nested.parallelism ?? nested.Parallelism
    );
  }
  // Only legacy PBKDF2 responses may omit the type or iteration count.
  const iterationsOnly = data.kdfIterations !== undefined && data.kdfMemory == null && data.kdfParallelism == null;
  const type = data.kdf === undefined && iterationsOnly ? 0 : data.kdf;
  const iterations = type === 0 && data.kdfIterations === undefined ? fallbackIterations : data.kdfIterations;
  return accountKdf(type, iterations, data.kdfMemory, data.kdfParallelism);
}
