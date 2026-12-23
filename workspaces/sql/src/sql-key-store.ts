import { DeveloperError } from '@leyyo/core';
import type { ProtectionKeyChanges, ProtectionKeyStore, StoredProtectionKey } from '@leyyo/protect';
import { SqlDuplicateError, type SqlBase } from '@leyyo/sql';

/** The table of the keys when the setup names none. */
export const PROTECT_SQL_TABLE = 'leyyo_protection_keys';

/** How a database writes what differs between them. */
interface SqlDialect {
  /** The placeholder of the parameter at `index` (from 1). */
  param(index: number): string;
  /** The statements that make the table when it is missing. */
  create(table: string): readonly string[];
  /** A query on the catalog with a row when the table exists (`table` is a checked name). */
  exists(table: string): string;
}

/** The types of the columns that differ between databases. */
interface ColumnTypes {
  /** A text of up to `length` characters. */
  text(length: number): string;
  /** The id, a 32-bit integer. */
  readonly integer: string;
}

const STANDARD_TYPES: ColumnTypes = {
  text: (length) => `VARCHAR(${String(length)})`,
  integer: 'INTEGER',
};

/**
 * The columns, the same on every database but their types. The times are ISO 8601 texts, as the
 * ring keeps them; `wrapped` leaves room for a data key wrapped by a KMS (protect-1).
 * @see ISO 8601
 */
const COLUMNS = (types: ColumnTypes): string =>
  [
    `id ${types.integer} NOT NULL PRIMARY KEY`,
    `made_at ${types.text(40)} NOT NULL`,
    `activates_at ${types.text(40)} NOT NULL`,
    `expires_at ${types.text(40)} NOT NULL`,
    `revoked_at ${types.text(40)}`,
    `revoke_reason ${types.text(1000)}`,
    `master_id ${types.text(255)} NOT NULL`,
    `wrapped ${types.text(2000)} NOT NULL`,
  ].join(', ');

/** The columns that `update` may change, by the field of `ProtectionKeyChanges`. */
const CHANGED_COLUMNS: Readonly<Record<keyof ProtectionKeyChanges, string>> = {
  revokedAt: 'revoked_at',
  revokeReason: 'revoke_reason',
  wrapped: 'wrapped',
  masterId: 'master_id',
};

/** The columns of a read, in the order of `COLUMNS`. */
const SELECTED =
  'id, made_at, activates_at, expires_at, revoked_at, revoke_reason, master_id, wrapped';

/**
 * Runs a statement of Oracle unless the table exists already (ORA-00955: the name is taken);
 * Oracle before 23ai has no `IF NOT EXISTS`.
 */
const ORACLE_UNLESS_EXISTS = (statement: string): string =>
  `BEGIN EXECUTE IMMEDIATE '${statement.replace(/'/g, "''")}'; EXCEPTION WHEN OTHERS THEN IF SQLCODE != -955 THEN RAISE; END IF; END;`;

/** The databases the store runs on, by the `tech` of their `@leyyo/sql` driver. */
const DIALECTS: Readonly<Record<string, SqlDialect>> = {
  postgres: {
    param: (index) => `$${String(index)}`,
    create: (table) => [`CREATE TABLE IF NOT EXISTS ${table} (${COLUMNS(STANDARD_TYPES)})`],
    exists: (table) => `SELECT 1 AS found WHERE to_regclass('${table}') IS NOT NULL`,
  },
  sqlite: {
    param: () => '?',
    create: (table) => [`CREATE TABLE IF NOT EXISTS ${table} (${COLUMNS(STANDARD_TYPES)})`],
    exists: (table) =>
      `SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = '${table}'`,
  },
  mysql: {
    param: () => '?',
    create: (table) => [`CREATE TABLE IF NOT EXISTS ${table} (${COLUMNS(STANDARD_TYPES)})`],
    exists: (table) =>
      `SELECT 1 AS found FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '${table}'`,
  },
  mssql: {
    // An array of parameters binds `@p0`, `@p1`, ... (`@leyyo/sql-mssql`).
    param: (index) => `@p${String(index - 1)}`,
    create: (table) => [
      `IF OBJECT_ID(N'${table}', N'U') IS NULL CREATE TABLE ${table} (${COLUMNS({ text: (length) => `NVARCHAR(${String(length)})`, integer: 'INT' })})`,
    ],
    exists: (table) => `SELECT 1 AS found WHERE OBJECT_ID(N'${table}', N'U') IS NOT NULL`,
  },
  oracle: {
    param: (index) => `:${String(index)}`,
    create: (table) => [
      ORACLE_UNLESS_EXISTS(
        `CREATE TABLE ${table} (${COLUMNS({ text: (length) => `VARCHAR2(${String(length)})`, integer: 'NUMBER(10)' })})`,
      ),
    ],
    exists: (table) => `SELECT 1 AS found FROM user_tables WHERE table_name = UPPER('${table}')`,
  },
};

const TABLE = /^[a-z_][a-z0-9_]{0,47}$/;

/** Gives the connection of `@leyyo/sql`, found by its name. */
type SqlSource = () => SqlBase;

/**
 * The key store of data protection on a connection of `@leyyo/sql`: one row per key in one table
 * (`leyyo_protection_keys` by default), next to the application's data. Two pods that make a key
 * at once insert the same id; the primary key lets one of them in (`SqlDuplicateError`), the other
 * gets `false` and loads it. Made by `ProtectSql.create().configure({ sql: 'main' }).attach()`.
 * @internal
 */
export class SqlKeyStore implements ProtectionKeyStore {
  private _dialect: SqlDialect | undefined;
  /** The table being made or checked for a store attached after the host's hook. */
  private _preparing: Promise<void> | undefined;

  /**
   * @param sqlName The name of the connection in `sqls`.
   * @param table The table of the keys.
   * @param _source Gives the connection.
   * @throws {DeveloperError} `leyyo.protect.sql.invalid-table` for a table name that is not
   * lowercase snake_case.
   */
  constructor(
    readonly sqlName: string,
    readonly table: string,
    private readonly _source: SqlSource,
  ) {
    if (!TABLE.test(table)) {
      throw new DeveloperError(
        'leyyo.protect.sql.invalid-table',
        `The table of the keys ${table} is not lowercase snake_case`,
        {
          sql: sqlName,
          table,
          hint: 'The table name goes into the statements of the store as it is, so only lowercase letters, digits and _ are taken (at most 48).',
          fix: `Name a plain table: .configure({ sql: '${sqlName}', table: '${PROTECT_SQL_TABLE}' }).`,
        },
      );
    }
  }

  /** Every stored key, in the order of their ids. */
  async list(): Promise<readonly StoredProtectionKey[]> {
    await this._preparing;
    const { db } = this._resolve();
    const answer = await db.execute(`SELECT ${SELECTED} FROM ${this.table} ORDER BY id`);
    return answer.rows.map((r) => this._toKey(r));
  }

  /** Inserts the key; `false` when a key has its id already. */
  async insert(key: StoredProtectionKey): Promise<boolean> {
    await this._preparing;
    const { db, dialect } = this._resolve();
    const values = [
      key.id,
      key.createdAt,
      key.activatesAt,
      key.expiresAt,
      key.revokedAt ?? null,
      key.revokeReason ?? null,
      key.masterId,
      key.wrapped,
    ];
    try {
      await db.execute(
        `INSERT INTO ${this.table} (${SELECTED}) VALUES (${values.map((_, index) => dialect.param(index + 1)).join(', ')})`,
        values,
      );
      return true;
    } catch (e) {
      if (e instanceof SqlDuplicateError) {
        return false;
      }
      throw e;
    }
  }

  /** Changes a stored key; a field set to `undefined` is cleared. */
  async update(id: number, changes: ProtectionKeyChanges): Promise<void> {
    await this._preparing;
    const { db, dialect } = this._resolve();
    const fields = (Object.keys(CHANGED_COLUMNS) as (keyof ProtectionKeyChanges)[]).filter((f) =>
      Object.hasOwn(changes, f),
    );
    if (fields.length === 0) {
      return;
    }
    const sets = fields.map((f, index) => `${CHANGED_COLUMNS[f]} = ${dialect.param(index + 1)}`);
    await db.execute(
      `UPDATE ${this.table} SET ${sets.join(', ')} WHERE id = ${dialect.param(fields.length + 1)}`,
      [...fields.map((f) => changes[f] ?? null), id],
    );
  }

  /** The statements that would make the table: none when it exists. */
  async plan(): Promise<readonly string[]> {
    return (await this.hasTable()) ? [] : this._resolve().dialect.create(this.table);
  }

  /** Makes the table when it is missing; may run again and on several pods. */
  async apply(): Promise<void> {
    const { db, dialect } = this._resolve();
    for (const statement of dialect.create(this.table)) {
      await db.execute(statement);
    }
  }

  /**
   * Takes the work that makes or checks the table of a store attached after the host's hook: a
   * read or a write that comes meanwhile waits for it and fails with its error (the ring loaded
   * right after the attach never reads a table that is still being made). Once it ended, failed
   * or not, the store goes to the database again.
   */
  prepared(work: Promise<void>): void {
    const preparing = work.finally(() => {
      if (this._preparing === preparing) {
        this._preparing = undefined;
      }
    });
    // Read by whoever waits; never an unhandled rejection without one.
    preparing.catch(() => undefined);
    this._preparing = preparing;
  }

  /** Whether the table exists, asked on the database's catalog. */
  async hasTable(): Promise<boolean> {
    const { db, dialect } = this._resolve();
    const answer = await db.execute(dialect.exists(this.table));
    return answer.rows.length > 0;
  }

  /**
   * The connection and its dialect.
   * @throws {DeveloperError} `leyyo.protect.sql.unsupported` on a database the store has no
   * statements for.
   */
  private _resolve(): { db: SqlBase; dialect: SqlDialect } {
    const db = this._source();
    this._dialect ??= this._dialectOf(db.tech);
    return { db, dialect: this._dialect };
  }

  private _dialectOf(tech: string): SqlDialect {
    const dialect = DIALECTS[tech];
    if (dialect === undefined) {
      throw new DeveloperError(
        'leyyo.protect.sql.unsupported',
        `The SQL key store does not run on ${tech}`,
        {
          sql: this.sqlName,
          tech,
          hint: `The store writes its own statements; it knows ${Object.keys(DIALECTS).join(', ')}.`,
          fix: 'Name a SQL connection of PostgreSQL, MySQL, SQLite, SQL Server or Oracle, or write a store of your own (README of @leyyo/protect).',
        },
      );
    }
    return dialect;
  }

  /** A row as a stored key; Oracle answers its column names in upper case. */
  private _toKey(raw: Readonly<Record<string, unknown>>): StoredProtectionKey {
    const r = Object.fromEntries(
      Object.entries(raw).map(([key, value]) => [key.toLowerCase(), value]),
    );
    // The columns are texts; a driver that answered another type is shown, never `[object Object]`.
    const text = (value: unknown): string | undefined =>
      value === null || value === undefined
        ? undefined
        : typeof value === 'string'
          ? value
          : JSON.stringify(value);
    const revokedAt = text(r['revoked_at']);
    const revokeReason = text(r['revoke_reason']);
    return {
      id: Number(r['id']),
      createdAt: text(r['made_at']) ?? '',
      activatesAt: text(r['activates_at']) ?? '',
      expiresAt: text(r['expires_at']) ?? '',
      masterId: text(r['master_id']) ?? '',
      wrapped: text(r['wrapped']) ?? '',
      ...(revokedAt === undefined ? {} : { revokedAt }),
      ...(revokeReason === undefined ? {} : { revokeReason }),
    };
  }
}
