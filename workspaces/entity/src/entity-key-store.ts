import { Injectable, OnBootstrap } from '@leyyo/core';
import { EntitySchemaHost, Repo, repositories, UniqueConflictError } from '@leyyo/entity';
import { RecordStoreHost } from '@leyyo/record';
import {
  ProtectionHost,
  type ProtectionKeyChanges,
  type ProtectionKeyStore,
  type StoredProtectionKey,
} from '@leyyo/protect';
import { ProtectionKey, type ProtectionKeyRecord } from './protection-key.ts';

/** Records read per page when the ring is loaded. */
const PAGE = 100;

/** Where the keys are kept; `ProtectEntity` makes the store from its options. */
export interface EntityKeyStoreOptions {
  /** The record store, by name; `main` when missing. */
  readonly store?: string;
  /** The collection of the keys; `protection_keys` when missing. */
  readonly collection?: string;
}

/** The repository of the keys. */
class ProtectionKeyRepo extends Repo<ProtectionKeyRecord> {
  constructor(options: EntityKeyStoreOptions) {
    super(ProtectionKey, {
      ...(options.store === undefined ? {} : { store: options.store }),
      collection: options.collection ?? 'protection_keys',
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

  /**
   * Takes where the keys are kept and makes the repository of the keys, so `entitySchema` plans
   * their collection before the ring first loads (`leyyo run entity.schema` on an empty schema).
   */
  constructor(options: EntityKeyStoreOptions = {}) {
    this._options = { ...options };
    this._repo();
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
 * Orders the bootstrap: the record stores open (`RecordStoreHost`) and the entity schema is made
 * (`EntitySchemaHost`: at start when `ENTITY_SCHEMA_ON_START` says so, and in a run of
 * `leyyo run entity.schema` or `core.schema`) before the key ring is loaded from them
 * (`ProtectionHost`), so the deploy step makes `protection_keys` on an empty schema. Joins the
 * application when the package is imported. Never call it yourself.
 */
@Injectable()
export class EntityKeyStoreHost {
  /** Nothing to do; its place in the order is what counts. */
  @OnBootstrap({ after: [RecordStoreHost, EntitySchemaHost], before: [ProtectionHost] })
  order(): Promise<void> {
    return Promise.resolve();
  }
}
