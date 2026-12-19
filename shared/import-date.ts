// Bitwarden timestamps may include a UTC offset and sub-millisecond precision.
// Store UTC milliseconds so cipher revisions sort and compare consistently.
export function normalizeImportDate(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  const match = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.exec(text);
  if (!match) return null;

  // Check the calendar day before applying the offset. Date rolls Feb 30 into March.
  const parsed = new Date(text);
  if (Number.isNaN(parsed.getTime()) || !new Date(match[1]).toISOString().startsWith(match[1])) return null;
  return parsed.toISOString();
}
