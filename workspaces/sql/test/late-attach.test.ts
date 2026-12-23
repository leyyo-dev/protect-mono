import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import {
  config,
  connections,
  DeveloperError,
  Injectable,
  logger,
  OnBootstrap,
  settings,
  tasks,
  testResets,
} from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { dataProtection, keyRing, ProtectionHost } from '@leyyo/protect';
import { ProtectSql, SqlKeyStoreHost } from '@leyyo/protect-sql';
import { SqlHost, sqls } from '@leyyo/sql';
import { SqlSqlite } from '@leyyo/sql-sqlite';

const MASTER = randomBytes(32).toString('base64');

/** Loads the config of a test with the master key and the given keys. */
function load(keys: Record<string, string> = {}): void {
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER, ...keys })] });
}

/** Whether the table exists on the database. */
async function hasTable(db: SqlSqlite, table: string): Promise<boolean> {
  const answer = await db.execute(
    `SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = '${table}'`,
  );
  return answer.rows.length > 0;
}

/** What the application does in a bootstrap hook between the host of the tables and the ring. */
const steps: { bootstrap: () => void } = { bootstrap: () => undefined };

@Injectable()
class AppSetup {
  @OnBootstrap({ after: [SqlKeyStoreHost], before: [ProtectionHost] })
  bootstrap(): void {
    steps.bootstrap();
  }
}

const HOSTS = [SqlHost, SqlKeyStoreHost, ProtectionHost, AppSetup];

afterEach(async () => {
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

describe('SQL key stores attached after the host prepared the tables (record-39)', () => {
  test('[protect-t141] a key store attached in a bootstrap hook after the host gets its table before the ring loads from it', async () => {
    load();
    const db = SqlSqlite.create('main').configure({ file: ':memory:' }).attach();
    steps.bootstrap = () => {
      ProtectSql.create().configure({ sql: 'main' }).attach();
    };
    const lifecycle = testTool.lifecycle(HOSTS);
    await lifecycle.start();
    try {
      const rows = await db.execute('SELECT id FROM leyyo_protection_keys');
      assert.equal(rows.rows.length, 1);
      assert.equal(keyRing.keys.length, 1);
      const p = dataProtection.forPurpose('t');
      assert.equal(p.unprotect(p.protect('x')), 'x');
    } finally {
      await lifecycle.stop();
    }
  });

  test('[protect-t142] where the start makes no schema, a key store attached in a bootstrap hook after the host stops the start on its missing table with leyyo.protect.sql.missing-table', async () => {
    load({ PROTECT_SQL_SCHEMA_ON_START: 'false' });
    SqlSqlite.create('main').configure({ file: ':memory:' }).attach();
    steps.bootstrap = () => {
      ProtectSql.create().configure({ sql: 'main' }).attach();
    };
    const error = await testTool.rejectionOf(testTool.lifecycle(HOSTS).start());
    assert.ok(error instanceof DeveloperError, String(error));
    assert.equal(error.params['$code'], 'leyyo.protect.sql.missing-table');
  });

  test('[protect-t143] a key store attached while the application runs gets its table at once; where the start makes no schema its missing table is logged as an error and the attach does not throw', async () => {
    load();
    const db = SqlSqlite.create('main').configure({ file: ':memory:' }).attach();
    steps.bootstrap = () => undefined;
    const lifecycle = testTool.lifecycle(HOSTS);
    await lifecycle.start();
    const lines = logger.$testCapture();
    try {
      const audit = ProtectSql.create('audit').configure({ sql: 'main', table: 'audit_keys' });
      // Read right after the attach: it waits for the table.
      assert.deepEqual(await audit.attach().list(), []);
      assert.equal(await hasTable(db, 'audit_keys'), true);
      config.$testReset();
      load({ PROTECT_SQL_SCHEMA_ON_START: 'false' });
      ProtectSql.create('ledger').configure({ sql: 'main', table: 'ledger_keys' }).attach();
      await testTool.until(() =>
        lines.some(
          (l) => l.message === 'a SQL key store attached after the start could not be prepared',
        ),
      );
      assert.equal(await hasTable(db, 'ledger_keys'), false);
    } finally {
      await lifecycle.stop();
    }
  });
});
