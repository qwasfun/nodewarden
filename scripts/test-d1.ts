import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { TestContext } from 'node:test';

export function createTestDatabase(ctx: TestContext, beforeBatch?: (statements: string[]) => Promise<void>) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  // Keep the real schema and SQL. Each D1 batch is a single SQLite transaction.
  const db = {
    prepare(sql: string) {
      let args: SQLInputValue[] = [];
      return {
        sql,
        bind(...values: SQLInputValue[]) { args = values; return this; },
        async run() {
          const result = sqlite.prepare(sql).run(...args);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...args) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...args) }; },
      };
    },
    async batch(statements: { sql: string; run(): Promise<unknown> }[]) {
      await beforeBatch?.(statements.map(({ sql }) => sql));
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
  return { sqlite, DB: db as unknown as D1Database };
}
