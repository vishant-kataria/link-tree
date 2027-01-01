import { neon } from '@neondatabase/serverless';
import { currentConfig, type Config } from '@/lib/config';
import { missingDatabase, storage } from '@/lib/storage';

export type SqlRow = Record<string, unknown>;

export interface HubSqlExecutor {
  query(sql: string, params?: unknown[]): Promise<{ rows: SqlRow[] }>;
}

let testSqlOverride: HubSqlExecutor | null = null;

// Programmatic test hook only (used by offline PGlite integration tests; never activated by env vars).
export function setHubSqlExecutorForTest(executor: HubSqlExecutor | null): void {
  testSqlOverride = executor;
}

export function isHubDatabaseConfigured(): boolean {
  if (testSqlOverride) return true;
  return !missingDatabase();
}

function getNeonSql() {
  const url = process.env.DATABASE_URL;
  if (!url) {
    throw new Error('Set DATABASE_URL to connect Link Tree storage.');
  }
  return neon(url);
}

export const hubStorage = {
  async profile(): Promise<Config> {
    if (testSqlOverride) {
      const res = await testSqlOverride.query(
        `SELECT value FROM public.settings WHERE id = 'profile'`,
      );
      const raw = res.rows[0]?.value;
      return currentConfig(typeof raw === 'string' ? JSON.parse(raw) : null);
    }
    return await storage.profile();
  },

  async readWallpaper(id: string): Promise<string | undefined> {
    if (testSqlOverride) {
      const res = await testSqlOverride.query(
        `SELECT value FROM public.settings WHERE id = $1`,
        [id],
      );
      const raw = res.rows[0]?.value;
      return typeof raw === 'string' ? raw : undefined;
    }
    return await storage.readWallpaper(id);
  },

  async saveProfile(
    value: Config & { linksRevision: number; profileRevision: number },
    uploads: Map<string, string>,
  ): Promise<boolean> {
    if (testSqlOverride) {
      const ids = value.gallery.items
        .map((item) => item.source)
        .filter((id) => id.startsWith('upload-'));
      // Execute the exact same atomic CTE used by native lib/storage.ts
      const res = await testSqlOverride.query(
        `
        WITH images AS (
          SELECT * FROM jsonb_each_text($1::jsonb)
        ), saved AS (
          INSERT INTO public.settings (id, value)
          SELECT 'profile', $2
          WHERE NOT EXISTS (
            SELECT FROM unnest($3::text[]) AS wanted(id)
            WHERE NOT EXISTS (SELECT FROM images WHERE images.key = wanted.id)
              AND NOT EXISTS (SELECT FROM public.settings s WHERE s.id = wanted.id)
          )
          ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value RETURNING id
        ), added AS (
          INSERT INTO public.settings (id, value)
          SELECT key, value FROM images WHERE EXISTS (SELECT FROM saved)
          ON CONFLICT DO NOTHING
        ), removed AS (
          DELETE FROM public.settings WHERE id ~ '^upload-[a-f0-9]{64}$'
            AND id <> ALL($3::text[]) AND EXISTS (SELECT FROM saved)
        )
        SELECT id FROM saved
        `,
        [JSON.stringify(Object.fromEntries(uploads)), JSON.stringify(value), ids],
      );
      return res.rows.length > 0;
    }
    return await storage.saveProfile(value, uploads);
  },

  // Atomic single-use write jti consumption backed by primary key uniqueness in Postgres.
  async consumeWriteGrant({
    jti,
    sessionId,
    expiresAtIso,
  }: {
    jti: string;
    sessionId: string;
    expiresAtIso: string;
  }): Promise<boolean> {
    if (testSqlOverride) {
      const res = await testSqlOverride.query(
        `INSERT INTO public.consumed_write_grants (jti, audience, session_id, consumed_at, expires_at)
         VALUES ($1, 'links', $2, NOW(), $3::timestamptz)
         ON CONFLICT (jti) DO NOTHING
         RETURNING jti`,
        [jti, sessionId, expiresAtIso],
      );
      return res.rows.length > 0;
    }
    const sql = getNeonSql();
    const rows = await sql`
      INSERT INTO public.consumed_write_grants (jti, audience, session_id, consumed_at, expires_at)
      VALUES (${jti}, 'links', ${sessionId}, NOW(), ${expiresAtIso}::timestamptz)
      ON CONFLICT (jti) DO NOTHING
      RETURNING jti
    `;
    return rows.length > 0;
  },

  // Revoke Hub-linked sessions in public.sessions while strictly preserving standalone native sessions
  // (where hub_session_id IS NULL).
  async revokeLinkedSessions({
    sessionId,
    sessionEpoch,
    all,
  }: {
    sessionId: string | null;
    sessionEpoch: number | null;
    all: boolean;
  }): Promise<number> {
    if (testSqlOverride) {
      if (all) {
        const res = await testSqlOverride.query(
          `DELETE FROM public.sessions WHERE hub_session_id IS NOT NULL RETURNING token`,
        );
        return res.rows.length;
      }
      let revoked = 0;
      if (sessionId) {
        const res = await testSqlOverride.query(
          `DELETE FROM public.sessions WHERE hub_session_id = $1 RETURNING token`,
          [sessionId],
        );
        revoked += res.rows.length;
      }
      if (sessionEpoch && sessionEpoch > 1) {
        const res = await testSqlOverride.query(
          `DELETE FROM public.sessions
           WHERE hub_session_id IS NOT NULL
             AND hub_session_epoch IS NOT NULL
             AND hub_session_epoch < $1
           RETURNING token`,
          [sessionEpoch],
        );
        revoked += res.rows.length;
      }
      return revoked;
    }

    const sql = getNeonSql();
    if (all) {
      const rows = await sql`
        DELETE FROM public.sessions
        WHERE hub_session_id IS NOT NULL
        RETURNING token
      `;
      return rows.length;
    }

    let revoked = 0;
    if (sessionId) {
      const rows = await sql`
        DELETE FROM public.sessions
        WHERE hub_session_id = ${sessionId}
        RETURNING token
      `;
      revoked += rows.length;
    }
    if (sessionEpoch && sessionEpoch > 1) {
      const rows = await sql`
        DELETE FROM public.sessions
        WHERE hub_session_id IS NOT NULL
          AND hub_session_epoch IS NOT NULL
          AND hub_session_epoch < ${sessionEpoch}
        RETURNING token
      `;
      revoked += rows.length;
    }
    return revoked;
  },
};
