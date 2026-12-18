export async function getRevisionDate(db: D1Database, userId: string): Promise<string> {
  const row = await db
    .prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?')
    .bind(userId)
    .first<{ revision_date: string }>();

  if (row?.revision_date) return row.revision_date;

  // Another request may have initialized the row after our SELECT.
  const initialized = await db.prepare(`
    INSERT INTO user_revisions(user_id, revision_date) VALUES (?, ?)
    ON CONFLICT(user_id) DO UPDATE SET revision_date = user_revisions.revision_date
    RETURNING revision_date
  `).bind(userId, new Date().toISOString()).first<{ revision_date: string }>();
  if (!initialized) throw new Error('Failed to initialize vault revision');
  return initialized.revision_date;
}

export function prepareRevisionUpdate(db: D1Database, userId: string): D1PreparedStatement {
  // The account revision identifies an entire cached sync response. Pick the
  // next millisecond inside the write, even under clock skew or concurrent writes.
  return db.prepare(`
    INSERT INTO user_revisions(user_id, revision_date) VALUES (?, ?)
    ON CONFLICT(user_id) DO UPDATE SET revision_date = max(
      excluded.revision_date,
      coalesce(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), '')
    )
    RETURNING revision_date
  `).bind(userId, new Date().toISOString());
}

export async function updateRevisionDate(db: D1Database, userId: string): Promise<string> {
  const updated = await prepareRevisionUpdate(db, userId).first<{ revision_date: string }>();
  if (!updated) throw new Error('Failed to update vault revision');
  return updated.revision_date;
}
