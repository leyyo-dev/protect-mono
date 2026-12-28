import {
  config,
  createAttachWatch,
  DeveloperError,
  type HookCall,
  Injectable,
  logger,
  OnBootstrap,
  OnReady,
  OnShutdown,
  OnVerify,
  schemaSteps,
  tasks,
  testResets,
} from '@leyyo/core';
import { dataProtection, ProtectionHost, type ProtectionKeyStore } from '@leyyo/protect';
import { SqlHost, sqls } from '@leyyo/sql';
import { ProtectSqlSchemaConfig } from './config/protect-sql-schema.config.ts';
import { PROTECT_SQL_TABLE, SqlKeyStore } from './sql-key-store.ts';
import { FQN } from './leyyo/namespace.ts';

/** Where data protection keeps its keys on `@leyyo/sql`. */
export interface ProtectSqlOptions {
  /** The SQL connection of `@leyyo/sql` that holds the table (`sqls.get(sql)`). */
  readonly sql: string;
  /** The table of the keys; `leyyo_protection_keys` when missing. Lowercase snake_case. */
  readonly table?: string;
}

/** The SQL key stores of the process, for the schema step and the host. */
const stores: SqlKeyStore[] = [];
/** Tells the host of a key store attached after its hook (`createAttachWatch` of `@leyyo/core`). */
const watch = createAttachWatch<SqlKeyStore>();

const log = logger.named(FQN.of('SqlKeyStoreHost'));

/**
 * The setup of the key store of data protection on a connection of `@leyyo/sql`:
 * `ProtectSql.create().configure({ sql: 'main' }).attach()`; the key ring reads `main`, so one
 * setup with the default name is what an application needs. The connection is found when the
 * ring first loads, at bootstrap.
 */
export class ProtectSql {
  private _options: ProtectSqlOptions | undefined;

  private constructor(private readonly _name: string) {}

  /** Starts the setup of the key store of a name (`main` by default). */
  static create(name = 'main'): ProtectSql {
    return new ProtectSql(name);
  }

  /**
   * Names the SQL connection and the table of the keys.
   * @throws {DeveloperError} `leyyo.protect.sql.configured` when called twice.
   */
  configure(options: ProtectSqlOptions): this {
    if (this._options !== undefined) {
      throw new DeveloperError(
        'leyyo.protect.sql.configured',
        `The key store ${this._name} is configured`,
        {
          name: this._name,
          fix: 'Call configure once per setup.',
        },
      );
    }
    this._options = options;
    return this;
  }

  /**
   * Adds the key store to `dataProtection`.
   * @throws {DeveloperError} `leyyo.protect.sql.not-configured` without `configure`,
   * `leyyo.protect.sql.invalid-table`, and the errors of `dataProtection.attach`.
   */
  attach(): ProtectionKeyStore {
    const options = this._options;
    if (options === undefined) {
      throw new DeveloperError(
        'leyyo.protect.sql.not-configured',
        `The key store ${this._name} names no SQL connection`,
        {
          name: this._name,
          fix: `ProtectSql.create('${this._name}').configure({ sql: 'main' }).attach()`,
        },
      );
    }
    const store = new SqlKeyStore(options.sql, options.table ?? PROTECT_SQL_TABLE, () =>
      sqls.get(options.sql),
    );
    const attached = dataProtection.attach(this._name, store);
    stores.push(store);
    watch.added(store);
    return attached;
  }
}

/** The steps named by `--step` of a run of `core.schema`; empty for every step. */
function stepsOf(args: readonly string[]): readonly string[] {
  return args.flatMap((arg, index) => (args[index - 1] === '--step' ? [arg] : []));
}

/** What the host does with the table of a key store: nothing, make it, or check that it exists. */
type TableStep = 'skip' | 'apply' | 'check';

/**
 * Orders the bootstrap: the SQL connections are read (`SqlHost`) and the table of the keys is made
 * when the start makes the schema, before the key ring is loaded from it (`ProtectionHost`). In a
 * run of `leyyo run core.schema` (its step `protect`) the table is made here too, so the ring of
 * that run loads on an empty schema; a dry run makes nothing. A key store attached after `prepare`
 * ran (inside a bootstrap hook that runs after it, or while the application runs) gets the same
 * step as it is attached. Joins the application when the package is imported. Never call it
 * yourself.
 */
@Injectable()
export class SqlKeyStoreHost {
  /**
   * Makes the tables of the SQL key stores, or checks that they exist.
   * @throws {DeveloperError} `leyyo.protect.sql.missing-table` when a table is missing and the
   * start does not make it.
   */
  @OnBootstrap({ after: [SqlHost], before: [ProtectionHost] })
  async prepare(): Promise<void> {
    const step = this._step();
    const list = [...stores];
    // From here on a key store is prepared as it is attached (record-39); one host watches.
    watch.unwatch();
    watch.begin();
    watch.watch(this._prepareLate);
    for (const store of list) {
      await this._prepare(store, step);
    }
  }

  /**
   * Waits for the key stores attached after `prepare` (inside a hook of the start), whose table
   * began to be made or checked as they were attached: a missing table stops the start here, as
   * in `prepare`. Runs at `ready` and again at `verify`, after every ready hook. One attached
   * while the application runs is prepared at once and its failure logged as an error.
   * @throws {DeveloperError} `leyyo.protect.sql.missing-table`, and what making a table throws.
   */
  @OnReady()
  @OnVerify()
  async prepareLate(call?: HookCall): Promise<void> {
    await watch.settle(call?.stage !== 'ready');
  }

  /** Ends the watch: a key store attached from here on is left as it is. */
  @OnShutdown()
  stop(): void {
    watch.unwatch();
  }

  /**
   * Prepares a key store attached after `prepare` the same way; the store keeps the work, so the
   * ring that reads it meanwhile waits for the table. A field, so one function is watched.
   */
  private readonly _prepareLate = (store: SqlKeyStore): void => {
    // What reading the config throws rejects the work like a missing table.
    const work = (async (): Promise<void> => this._prepare(store, this._step()))();
    store.prepared(work);
    watch.late(work, (e) => {
      log.error('a SQL key store attached after the start could not be prepared', e, {
        sql: store.sqlName,
        table: store.table,
      });
    });
  };

  /** What this run does with the tables: a dry run nothing, a schema run or a start that makes the schema makes them, every other start checks them. */
  private _step(): TableStep {
    const request = tasks.requested;
    if (request?.name.endsWith('.schema') === true && request.args.includes('--dry-run')) {
      return 'skip';
    }
    if (request?.name === 'core.schema') {
      const steps = stepsOf(request.args);
      if (steps.length === 0 || steps.includes('protect')) {
        return 'apply';
      }
    }
    return schemaSteps.isOnStart(config.get(ProtectSqlSchemaConfig).onStart) ? 'apply' : 'check';
  }

  /**
   * Makes the table of a key store, or checks that it exists.
   * @throws {DeveloperError} `leyyo.protect.sql.missing-table`.
   */
  private async _prepare(store: SqlKeyStore, step: TableStep): Promise<void> {
    if (step === 'skip') {
      return;
    }
    if (step === 'apply') {
      await store.apply();
      return;
    }
    if (!(await store.hasTable())) {
      throw new DeveloperError(
        'leyyo.protect.sql.missing-table',
        `The table ${store.table} of the data protection keys is missing on SQL connection ${store.sqlName}`,
        {
          sql: store.sqlName,
          table: store.table,
          hint: 'The key ring loads at bootstrap; without its table every protected payload would fail. Outside development and test the start does not change the schema.',
          fix: 'Run leyyo run core.schema (its step protect) against this database before starting the service, or set PROTECT_SQL_SCHEMA_ON_START=true (or SCHEMA_ON_START=true).',
        },
      );
    }
  }
}

/** Makes the table of every SQL key store. */
async function applyAll(): Promise<void> {
  for (const store of stores) {
    await store.apply();
  }
}

// The step `protect` of `leyyo run core.schema`, the one deploy step of every package's schema.
schemaSteps.add({
  name: 'protect',
  plan: async () => (await Promise.all(stores.map((s) => s.plan()))).flat(),
  apply: applyAll,
});

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.sql.stores', () => {
  stores.splice(0);
  watch.$testReset();
});
