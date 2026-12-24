import { DeveloperError } from '@leyyo/core';
import { dataProtection, type ProtectionKeyStore } from '@leyyo/protect';
import {
  EntityKeyStore,
  entityKeyStoreWatch,
  type EntityKeyStoreOptions,
} from './entity-key-store.ts';

/** Where data protection keeps its keys on a record store of `@leyyo/entity`. */
export interface ProtectEntityOptions extends EntityKeyStoreOptions {
  /** The record store the keys live in, by name (`main` of the application's record stores). */
  readonly store: string;
}

/**
 * The setup of the key store of data protection on a record store:
 * `ProtectEntity.create().configure({ store: 'main' }).attach()`; the key ring reads `main`, so
 * one setup with the default name is what an application needs. The record store is found when
 * the ring first loads, at bootstrap.
 */
export class ProtectEntity {
  private _options: ProtectEntityOptions | undefined;

  private constructor(private readonly _name: string) {}

  /** Starts the setup of the key store of a name (`main` by default). */
  static create(name = 'main'): ProtectEntity {
    return new ProtectEntity(name);
  }

  /**
   * Names the record store and the collection of the keys.
   * @throws {DeveloperError} `leyyo.protect.entity.configured` when called twice.
   */
  configure(options: ProtectEntityOptions): this {
    if (this._options !== undefined) {
      throw new DeveloperError(
        'leyyo.protect.entity.configured',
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
   * @throws {DeveloperError} `leyyo.protect.entity.not-configured` without `configure`, and the
   * errors of `dataProtection.attach`.
   */
  attach(): ProtectionKeyStore {
    const options = this._options;
    if (options === undefined) {
      throw new DeveloperError(
        'leyyo.protect.entity.not-configured',
        `The key store ${this._name} names no record store`,
        {
          name: this._name,
          fix: `ProtectEntity.create('${this._name}').configure({ store: 'main' }).attach()`,
        },
      );
    }
    const store = new EntityKeyStore(options);
    const attached = dataProtection.attach(this._name, store);
    entityKeyStoreWatch.added(store);
    return attached;
  }
}
