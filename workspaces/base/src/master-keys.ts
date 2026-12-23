import { DeveloperError, testResets } from '@leyyo/core';
import { envMasterKeyProvider } from './env-master-key-provider.ts';
import type { MasterKeyProvider } from './master-key-provider.ts';

/** Options of `masterKeys.use`. */
export interface MasterKeysUseOptions {
  /**
   * The provider only unwraps what it wrapped before, and wraps nothing new: the old service while
   * the keys move to another one with `keyRing.rewrap()`.
   */
  readonly isUnwrapOnly?: boolean;
}

/**
 * The master key providers of data protection: which one wraps the data keys of the key ring, and
 * which ones still unwrap. Without a call, the master keys of the configuration
 * (`PROTECT_MASTER_KEYS`) do both.
 *
 * ```ts
 * masterKeys.use(new AwsMasterKeyProvider({ client: new KMSClient(), key: 'arn:aws:kms:...' }));
 * ```
 *
 * To move from the configuration to a service: set the provider, keep `PROTECT_MASTER_KEYS`,
 * deploy, call `keyRing.rewrap()` once, then remove `PROTECT_MASTER_KEYS`.
 */
export interface MasterKeys {
  /** The provider that wraps new keys: the one set with `use`, else the configuration's. */
  readonly wrapping: MasterKeyProvider;
  /** Every provider that unwraps, the wrapping one first, the configuration's last. */
  readonly providers: readonly MasterKeyProvider[];
  /**
   * Sets the provider that wraps the data keys from now on (once, at startup, before
   * `lifecycle.start()`), or with `isUnwrapOnly` adds one that only unwraps.
   * @throws {DeveloperError} `leyyo.protect.master-keys-set` when a second provider is to wrap, or
   * a name is used twice.
   */
  use(provider: MasterKeyProvider, options?: MasterKeysUseOptions): void;
  /** The provider whose key has this id; `undefined` when no provider owns it. */
  find(masterId: string): MasterKeyProvider | undefined;
  /** Forgets the providers set. Only for tests. */
  $testReset(): void;
}

class MasterKeysImpl implements MasterKeys {
  private _wrapping: MasterKeyProvider | undefined;
  private _others: MasterKeyProvider[] = [];

  get wrapping(): MasterKeyProvider {
    return this._wrapping ?? envMasterKeyProvider;
  }

  get providers(): readonly MasterKeyProvider[] {
    return [
      ...(this._wrapping === undefined ? [] : [this._wrapping]),
      ...this._others,
      envMasterKeyProvider,
    ];
  }

  use(provider: MasterKeyProvider, options: MasterKeysUseOptions = {}): void {
    const isTaken = this.providers.some((p) => p.name === provider.name);
    if (isTaken || (options.isUnwrapOnly !== true && this._wrapping !== undefined)) {
      throw new DeveloperError(
        'leyyo.protect.master-keys-set',
        isTaken
          ? `The master key provider ${provider.name} is set twice`
          : `A second master key provider is to wrap: ${provider.name} after ${this.wrapping.name}`,
        {
          provider: provider.name,
          wrapping: this.wrapping.name,
          hint: 'One provider wraps the data keys; a second one would leave it to the order of the calls which service holds the keys of the ring.',
          fix: 'Call masterKeys.use(provider) once, at startup; the service the keys move away from is added with masterKeys.use(old, { isUnwrapOnly: true }).',
        },
      );
    }
    if (options.isUnwrapOnly === true) {
      this._others.push(provider);
    } else {
      this._wrapping = provider;
    }
  }

  find(masterId: string): MasterKeyProvider | undefined {
    return this.providers.find((p) => p.owns(masterId));
  }

  $testReset(): void {
    this._wrapping = undefined;
    this._others = [];
  }
}

/** The master key providers of data protection: `masterKeys.use(provider)`. */
export const masterKeys: MasterKeys = new MasterKeysImpl();

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.master-keys', () => {
  masterKeys.$testReset();
});
