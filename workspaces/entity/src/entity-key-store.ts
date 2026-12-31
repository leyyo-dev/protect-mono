import {
  config,
  createAttachWatch,
  type HookCall,
  Injectable,
  logger,
  OnBootstrap,
  OnReady,
  OnShutdown,
  OnVerify,
  schemaSteps,
  testResets,
} from '@leyyo/core';
import {
  entitySchema,
  EntitySchemaConfig,
  EntitySchemaHost,
  type EntitySchemaOptions,
  Repo,
  repositories,
  UniqueConflictError,
} from '@leyyo/entity';
import { RecordStoreHost, recordStores } from '@leyyo/record';
import {
  ProtectionHost,
  type ProtectionKeyChanges,
  type ProtectionKeyStore,
  type StoredProtectionKey,
} from '@leyyo/protect';
import { ProtectionKey, type ProtectionKeyRecord } from './protection-key.ts';
import { FQN } from './leyyo/namespace.ts';

/** Records read per page when the ring is loaded. */
const PAGE = 100;
/** How long the collection of a late key store may take: 10 minutes, as `EntitySchemaHost`. */
const SCHEMA_TIMEOUT_MS = 600_000;
/** The record store of the keys when the setup names none. */
const DEFAULT_STORE = 'main';

const log = logger.named(FQN.of('EntityKeyStoreHost'));

/** Where the keys are kept; `ProtectEntity` makes the store from its options. */
export interface EntityKeyStoreOptions {
  /** The record store, by name; `main` when missing. */
  readonly store?: string;
  /** The collection of the keys; `leyyo_entity_protection_keys` when missing. */
  readonly collection?: string;
}

/** The repository of the keys. */
class ProtectionKeyRepo extends Repo<ProtectionKeyRecord> {
  constructor(options: EntityKeyStoreOptions) {
    super(ProtectionKey, {
      ...(options.store === undefined ? {} : { store: options.store }),
      collection: options.collection ?? 'leyyo_entity_protection_keys',
      // The ring gives the ids: the next number, so two pods making a key at once collide.
      ids: 'given',
      leyyoOwned: true,
    });
  }
}

/**
 * The key store of data protection on a record store of `@leyyo/entity`: one record of
 * `leyyo.protect.ProtectionKey` per key, in the application's own database, next to its data.
 * Two pods that make a key at once insert the same id; the store's unique id lets one of them in.
 * Made by `ProtectEntity.create().configure({ store: 'main' }).attach()`; not exported.
 */
export class EntityKeyStore implements ProtectionKeyStore {
  private readonly _options: EntityKeyStoreOptions;
  /** The collection being made for a store attached after the host's hook. */
  private _preparing: Promise<void> | undefined;

  /**
   * Takes where the keys are kept and makes the repository of the keys, so `entitySchema` plans
   * their collection before the ring first loads (`leyyo run entity.schema` on an empty schema).
   */
  constructor(options: EntityKeyStoreOptions = {}) {
    this._options = { ...options };
    this._repo();
  }

  /** The record store that holds the keys, by name. */
  get storeName(): string {
    return this._options.store ?? DEFAULT_STORE;
  }

  /**
   * Takes the work that makes the collection of a store attached after the host's hook: a read or
   * a write that comes meanwhile waits for it and fails with its error. Once it ended, failed or
   * not, the store goes to the record store again.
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

  /**
   * Every stored key, read page by page in the order of their ids, each page after the last id of
   * the page before (a keyset), never by offset. The ring itself only adds keys, each with the
   * next id, so they join at the end of that order and an offset would pass none; but the store is
   * the application's own database (protect-3), and a key record removed there while the ring
   * loads would pull the later ones forward: an offset would then pass a key, whose payloads fail
   * as an unknown key until the next load, and `max + 1` of a new key could miss the highest id.
   */
  async list(): Promise<readonly StoredProtectionKey[]> {
    await this._preparing;
    const out: StoredProtectionKey[] = [];
    let after: number | undefined;
    for (;;) {
      const page = await this._repo().list(
        {
          ...(after === undefined ? {} : { where: [{ name: 'id', op: 'gt', values: [after] }] }),
          orderBy: [{ name: 'id', direction: 'asc' }],
        },
        { limit: PAGE, isConsistent: true },
      );
      out.push(...page.items.map((r) => this._toKey(r)));
      const last = page.items.at(-1);
      if (last === undefined || page.items.length < PAGE) {
        return out;
      }
      after = last.id;
    }
  }

  /** Inserts the key; `false` when a key has its id already. */
  async insert(key: StoredProtectionKey): Promise<boolean> {
    await this._preparing;
    try {
      await this._repo().insert(this._toRecord(key));
      return true;
    } catch (e) {
      if (e instanceof UniqueConflictError && e.params['field'] === 'id') {
        return false;
      }
      throw e;
    }
  }

  /** Changes a stored key. */
  async update(id: number, changes: ProtectionKeyChanges): Promise<void> {
    await this._preparing;
    await this._repo().update(id, changes);
  }

  /** The repository of the keys, made at its first use. */
  private _repo(): Repo<ProtectionKeyRecord> {
    const found = repositories.find(ProtectionKey);
    return found === undefined
      ? new ProtectionKeyRepo(this._options)
      : (found as unknown as Repo<ProtectionKeyRecord>);
  }

  private _toKey(r: ProtectionKeyRecord): StoredProtectionKey {
    return {
      id: r.id,
      createdAt: r.madeAt,
      activatesAt: r.activatesAt,
      expiresAt: r.expiresAt,
      masterId: r.masterId,
      wrapped: r.wrapped,
      ...(r.revokedAt === undefined ? {} : { revokedAt: r.revokedAt }),
      ...(r.revokeReason === undefined ? {} : { revokeReason: r.revokeReason }),
    };
  }

  private _toRecord(key: StoredProtectionKey): Partial<ProtectionKeyRecord> {
    const { createdAt, ...rest } = key;
    return { ...rest, madeAt: createdAt };
  }
}

/**
 * Tells the host of a key store attached after its hook (`createAttachWatch` of `@leyyo/core`).
 * @internal
 */
export const entityKeyStoreWatch = createAttachWatch<EntityKeyStore>();

/**
 * Orders the bootstrap: the record stores open (`RecordStoreHost`) and the entity schema is made
 * (`EntitySchemaHost`: at start when `ENTITY_SCHEMA_ON_START` says so, and in a run of
 * `leyyo run entity.schema` or `core.schema`) before the key ring is loaded from them
 * (`ProtectionHost`), so the deploy step makes `leyyo_entity_protection_keys` on an empty schema. A key store
 * attached after `order` ran (inside a bootstrap hook that runs after it, or while the application
 * runs) gets its collection as it is attached, where the start or the task makes the schema. Joins
 * the application when the package is imported. Never call it yourself.
 */
@Injectable()
export class EntityKeyStoreHost {
  /**
   * Its place in the order is what counts for the key stores attached so far: `EntitySchemaHost`
   * made their collections. From here on one is prepared as it is attached.
   */
  @OnBootstrap({ after: [RecordStoreHost, EntitySchemaHost], before: [ProtectionHost] })
  order(): Promise<void> {
    // One host watches.
    entityKeyStoreWatch.unwatch();
    entityKeyStoreWatch.begin();
    entityKeyStoreWatch.watch(this._prepareLate);
    return Promise.resolve();
  }

  /**
   * Waits for the key stores attached after `order` inside the start, whose collection began to be
   * made as they were attached: one that cannot be made stops the start here, as in
   * `EntitySchemaHost`. Runs at `ready` and again at `verify`, after every ready hook. One attached
   * while the application runs is prepared at once and its failure logged as an error.
   * @throws {unknown} the errors of `entitySchema.apply`.
   */
  @OnReady({ before: [EntitySchemaHost], timeoutMs: SCHEMA_TIMEOUT_MS })
  @OnVerify({ before: [EntitySchemaHost], timeoutMs: SCHEMA_TIMEOUT_MS })
  async prepareLate(call?: HookCall): Promise<void> {
    await entityKeyStoreWatch.settle(call?.stage !== 'ready');
  }

  /** Ends the watch: a key store attached from here on is left as it is. */
  @OnShutdown()
  stop(): void {
    entityKeyStoreWatch.unwatch();
  }

  /**
   * Makes the collection of a key store attached after `order`; the store keeps the work, so the
   * ring that reads it meanwhile waits for it. A field, so one function is watched.
   */
  private readonly _prepareLate = (store: EntityKeyStore): void => {
    const work = this._prepare(store);
    store.prepared(work);
    entityKeyStoreWatch.late(work, (e) => {
      log.error('an entity key store attached after the start could not be prepared', e, {
        store: store.storeName,
      });
    });
  };

  /**
   * The step `EntitySchemaHost` takes at bootstrap, for the record store of one key store: the
   * collections where the start makes the schema, the plan of a schema task in its run, nothing in
   * any other process (`staging`, `production`: the deploy step made it).
   */
  private async _prepare(store: EntityKeyStore): Promise<void> {
    // The record store may be attached right after the key store, in the same turn.
    await Promise.resolve();
    if (!schemaSteps.isOnStart(config.get(EntitySchemaConfig).onStart)) {
      await entitySchema.applyEarly();
      return;
    }
    if (recordStores.find(store.storeName) === undefined) {
      // Attached later: `EntitySchemaHost` makes its collections in its late pass.
      return;
    }
    // `onlyNew` leaves out what an earlier pass made; an `@leyyo/entity` before 2.0.135 has no such
    // option and ensures the collections of the store again, which changes nothing.
    const options: EntitySchemaOptions & { readonly onlyNew: boolean } = {
      stores: [store.storeName],
      onlyNew: true,
    };
    await entitySchema.apply(options);
  }
}

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.entity.watch', () => {
  entityKeyStoreWatch.$testReset();
});
