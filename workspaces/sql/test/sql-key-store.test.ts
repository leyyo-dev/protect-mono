import { afterEach, beforeAll, beforeEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import {
  config,
  connections,
  DeveloperError,
  schemaSteps,
  settings,
  tasks,
  testResets,
} from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { dataProtection, keyRing } from '@leyyo/protect';
import { ProtectSql, SqlKeyStoreHost } from '@leyyo/protect-sql';
import { sqls } from '@leyyo/sql';
import { SqlSqlite } from '@leyyo/sql-sqlite';
import type { SqlKeyStore as SqlKeyStoreOfSource } from '../src/sql-key-store.ts';

// `SqlKeyStore` is internal: its tests run on the sources only (see CONTRIBUTING.md). Under `dist` a
// static import would load a second copy of the package beside the built one.
const IS_DIST = process.env['LEYYO_TEST_MODE'] === 'dist';
let SqlKeyStore: typeof SqlKeyStoreOfSource;

beforeAll(async () => {
  if (!IS_DIST) {
    ({ SqlKeyStore } = await import('../src/sql-key-store.ts'));
  }
});

const MASTER = randomBytes(32).toString('base64');

/** A key as the ring stores it. */
const KEY = {
  id: 1,
  createdAt: '2026-12-18T00:00:00.000Z',
  activatesAt: '2026-12-18T00:00:00.000Z',
  expiresAt: '2027-03-18T00:00:00.000Z',
  masterId: 'm',
  wrapped: 'w',
};

/** Loads the config of a test with the master key and the given keys. */
function load(keys: Record<string, string> = {}): void {
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER, ...keys })] });
}

/** A database in memory, attached as `main`. */
async function database(): Promise<SqlSqlite> {
  const db = SqlSqlite.create('main').configure({ file: ':memory:' }).attach();
  await db.connect();
  return db;
}

beforeEach(() => {
  load();
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const db of sqls.list()) {
    await db.close();
  }
  tasks.$testReset();
  dataProtection.$testReset();
  connections.$testReset();
  sqls.$testReset();
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
});

describe('the SQL key store', () => {
  test('[protect-t73] keeps the keys as rows, wrapped, and the ring reads them back', async () => {
    const db = await database();
    const store = ProtectSql.create().configure({ sql: 'main' }).attach();
    await new SqlKeyStoreHost().prepare();
    await keyRing.refresh();
    await keyRing.create();
    const rows = await db.execute('SELECT id, wrapped, made_at FROM leyyo_protection_keys');
    assert.equal(rows.rows.length, 2);
    assert.equal(typeof rows.rows[0]?.['made_at'], 'string');
    assert.deepEqual(
      (await store.list()).map((k) => k.id),
      [1, 2],
    );
    const p = dataProtection.forPurpose('t');
    assert.equal(p.unprotect(p.protect('x')), 'x');
    await keyRing.revoke(2, 'test');
    const revoked = (await store.list()).find((k) => k.id === 2);
    assert.equal(revoked?.revokeReason, 'test');
    assert.equal(typeof revoked.revokedAt, 'string');
    assert.equal((await store.list())[0]?.revokedAt, undefined);
  });

  test.skipIf(IS_DIST)(
    '[protect-t74] a second insert of an id is refused, not thrown',
    async () => {
      await database();
      const store = new SqlKeyStore('main', 'keys', () => sqls.get('main'));
      await store.apply();
      assert.equal(await store.insert(KEY), true);
      assert.equal(await store.insert({ ...KEY, wrapped: 'other' }), false);
      assert.equal((await store.list())[0]?.wrapped, 'w');
    },
  );

  test('[protect-t75] the schema step protect plans the missing table only and makes it once', async () => {
    await database();
    const store = ProtectSql.create().configure({ sql: 'main', table: 'keys' }).attach();
    const step = schemaSteps.list().find((s) => s.name === 'protect');
    assert.ok(step !== undefined);
    const planned = await step.plan();
    assert.equal(planned.length, 1);
    assert.match(planned[0] ?? '', /CREATE TABLE IF NOT EXISTS keys/);
    await step.apply();
    await step.apply();
    assert.deepEqual(await step.plan(), []);
    assert.deepEqual(await store.list(), []);
  });

  test('[protect-t76] a start that makes no schema stops on a missing table with leyyo.protect.sql.missing-table', async () => {
    config.$testReset();
    load({ PROTECT_SQL_SCHEMA_ON_START: 'false' });
    await database();
    ProtectSql.create().configure({ sql: 'main' }).attach();
    await assert.rejects(
      new SqlKeyStoreHost().prepare(),
      (e: unknown) =>
        e instanceof DeveloperError && e.params['$code'] === 'leyyo.protect.sql.missing-table',
    );
  });

  test.skipIf(IS_DIST)(
    '[protect-t77] a run of core.schema makes the table at bootstrap; its dry run makes nothing',
    async () => {
      config.$testReset();
      load({ PROTECT_SQL_SCHEMA_ON_START: 'false' });
      await database();
      const store = new SqlKeyStore('main', 'leyyo_protection_keys', () => sqls.get('main'));
      ProtectSql.create().configure({ sql: 'main' }).attach();
      const requested = vi.spyOn(tasks, 'requested', 'get');
      requested.mockReturnValue({ name: 'core.schema', args: ['--dry-run'], shouldExit: false });
      await new SqlKeyStoreHost().prepare();
      assert.equal(await store.hasTable(), false);
      requested.mockReturnValue({
        name: 'core.schema',
        args: ['--step', 'entity'],
        shouldExit: false,
      });
      await assert.rejects(new SqlKeyStoreHost().prepare(), DeveloperError);
      requested.mockReturnValue({ name: 'core.schema', args: [], shouldExit: false });
      await new SqlKeyStoreHost().prepare();
      assert.equal(await store.hasTable(), true);
    },
  );

  test('[protect-t78] the setup refuses a second configure, a missing one and a table that is not snake_case', () => {
    const codeOf = (work: () => unknown): unknown => {
      try {
        work();
      } catch (e) {
        return e instanceof DeveloperError ? e.params['$code'] : e;
      }
      return undefined;
    };
    const setup = ProtectSql.create('a').configure({ sql: 'main' });
    assert.equal(
      codeOf(() => setup.configure({ sql: 'main' })),
      'leyyo.protect.sql.configured',
    );
    assert.equal(
      codeOf(() => ProtectSql.create('b').attach()),
      'leyyo.protect.sql.not-configured',
    );
    assert.equal(
      codeOf(() => ProtectSql.create('c').configure({ sql: 'main', table: 'Keys;' }).attach()),
      'leyyo.protect.sql.invalid-table',
    );
  });

  test.skipIf(IS_DIST)(
    '[protect-t79] a database it has no statements for is a developer error',
    async () => {
      const db = await database();
      vi.spyOn(db, 'tech', 'get').mockReturnValue('db2');
      const store = new SqlKeyStore('main', 'keys', () => db);
      await assert.rejects(
        store.list(),
        (e: unknown) =>
          e instanceof DeveloperError && e.params['$code'] === 'leyyo.protect.sql.unsupported',
      );
    },
  );
});
