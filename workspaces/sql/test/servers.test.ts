import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, connections, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { sqls, type SqlBase } from '@leyyo/sql';
import { SqlMssql, SqlMssqlConfig } from '@leyyo/sql-mssql';
import { SqlMysql, SqlMysqlConfig } from '@leyyo/sql-mysql';
import { SqlOracle, SqlOracleConfig } from '@leyyo/sql-oracle';
import { SqlPostgres, SqlPostgresConfig } from '@leyyo/sql-postgres';
import { vitestKit } from '@leyyo/test/vitest';

// Runs against real servers when SQL_POSTGRES_HOST, SQL_MYSQL_HOST, SQL_MSSQL_HOST or
// SQL_ORACLE_HOST is set, with the other keys of their configs (ly-postgres, ly-mysql, ly-mssql,
// ly-oracle); skipped otherwise. Each run has a table of its own and drops it at the end, so a
// shared server is fine.
// `SqlKeyStore` is internal: these tests run on the sources only (see CONTRIBUTING.md).
const IS_DIST = process.env['LEYYO_TEST_MODE'] === 'dist';
const TABLE = `protect_keys_t${String(process.pid)}`;
const PREFIXES = ['SQL_POSTGRES', 'SQL_MYSQL', 'SQL_MSSQL', 'SQL_ORACLE'] as const;
// The keys as the process got them, before a config load clears the passwords.
const KEYS = Object.fromEntries(
  PREFIXES.flatMap((prefix) =>
    Object.entries(testTool.envOf(prefix)).map(([key, value]) => [
      `${prefix}_${key.replace(/[A-Z]/g, (c) => `_${c}`).toUpperCase()}`,
      value,
    ]),
  ),
);

/**
 * Makes the table twice, inserts, refuses a taken id, changes and lists the keys on the
 * connection `make` gives, then drops the table.
 */
async function runServer(make: () => SqlBase): Promise<void> {
  config.load({ sources: [testTool.source({ ...KEYS })] });
  try {
    await runOn(make());
  } finally {
    await cleanUp();
  }
}

// A server each, so each has its own line in docs/real-runs.json.
describe.skipIf(IS_DIST || testTool.envOf('SQL_POSTGRES')['host'] === undefined)(
  'the SQL key store on PostgreSQL',
  () => {
    vitestKit.useRealRun({
      package: '@leyyo/protect-sql',
      target: 'PostgreSQL 16 (postgres:16-alpine)',
      kind: 'container',
    });
    test('[protect-t80] keeps, refuses a taken id, changes and lists the keys on PostgreSQL', async () => {
      await assert.doesNotReject(
        runServer(() =>
          SqlPostgres.create('main').configure(config.get(SqlPostgresConfig)).attach(),
        ),
      );
    });
  },
);

describe.skipIf(IS_DIST || testTool.envOf('SQL_MYSQL')['host'] === undefined)(
  'the SQL key store on MySQL',
  () => {
    vitestKit.useRealRun({
      package: '@leyyo/protect-sql',
      target: 'MySQL 8.4 (mysql:8.4)',
      kind: 'container',
    });
    test('[protect-t127] keeps, refuses a taken id, changes and lists the keys on MySQL', async () => {
      await assert.doesNotReject(
        runServer(() => SqlMysql.create('main').configure(config.get(SqlMysqlConfig)).attach()),
      );
    });
  },
);

describe.skipIf(IS_DIST || testTool.envOf('SQL_MSSQL')['host'] === undefined)(
  'the SQL key store on SQL Server',
  () => {
    vitestKit.useRealRun({
      package: '@leyyo/protect-sql',
      target: 'SQL Server 2025 (mcr.microsoft.com/mssql/server:2025-latest)',
      kind: 'container',
    });
    test('[protect-t128] keeps, refuses a taken id, changes and lists the keys on SQL Server', async () => {
      await assert.doesNotReject(
        runServer(() =>
          // ly-mssql answers with a self-signed certificate.
          SqlMssql.create('main')
            .configure(config.get(SqlMssqlConfig))
            .native({ options: { trustServerCertificate: true } })
            .attach(),
        ),
      );
    });
  },
);

describe.skipIf(IS_DIST || testTool.envOf('SQL_ORACLE')['host'] === undefined)(
  'the SQL key store on Oracle',
  () => {
    vitestKit.useRealRun({
      package: '@leyyo/protect-sql',
      target: 'Oracle Database 23ai Free (gvenzl/oracle-free:23-slim)',
      kind: 'container',
    });
    test('[protect-t129] keeps, refuses a taken id, changes and lists the keys on Oracle', async () => {
      await assert.doesNotReject(
        runServer(() => SqlOracle.create('main').configure(config.get(SqlOracleConfig)).attach()),
      );
    });
  },
);

/** Drops the table and closes the connections, so the next server starts from nothing. */
async function cleanUp(): Promise<void> {
  for (const db of sqls.list()) {
    await db.execute(`DROP TABLE ${TABLE}`).catch(() => undefined);
    await db.close();
  }
  connections.$testReset();
  sqls.$testReset();
  config.$testReset();
  await testResets.$testRun();
}

/** Makes the table twice, inserts, refuses a taken id, changes and lists the keys. */
async function runOn(db: SqlBase): Promise<void> {
  const { SqlKeyStore } = await import('../src/sql-key-store.ts');
  await db.connect();
  const store = new SqlKeyStore('main', TABLE, () => db);
  assert.equal(await store.hasTable(), false);
  await store.apply();
  await store.apply();
  assert.equal(await store.hasTable(), true);
  assert.deepEqual(await store.plan(), []);
  const key = {
    id: 2,
    createdAt: '2026-12-18T00:00:00.000Z',
    activatesAt: '2026-12-18T00:00:00.000Z',
    expiresAt: '2027-03-18T00:00:00.000Z',
    masterId: 'm1',
    wrapped: 'w'.repeat(300),
  };
  assert.equal(await store.insert(key), true);
  assert.equal(await store.insert({ ...key, id: 1 }), true);
  assert.equal(await store.insert({ ...key, wrapped: 'other' }), false);
  await store.update(2, { revokedAt: '2026-12-19T00:00:00.000Z', revokeReason: 'leaked' });
  await store.update(1, { masterId: 'm2', wrapped: 'again' });
  assert.deepEqual(await store.list(), [
    { ...key, id: 1, masterId: 'm2', wrapped: 'again' },
    { ...key, revokedAt: '2026-12-19T00:00:00.000Z', revokeReason: 'leaked' },
  ]);
}
