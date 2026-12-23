import { config, DeveloperError } from '@leyyo/core';
import { ProtectConfig } from './config/protect.config.ts';
import { protectCrypto } from './crypto.ts';
import type { MasterKeyProvider, WrappedDataKey } from './master-key-provider.ts';

/** A master key: 32 bytes in base64 or base64url. */
const BASE64 = /^[A-Za-z0-9+/_-]+={0,2}$/;

/** A master key with its id. */
interface MasterKey {
  readonly id: string;
  readonly key: Buffer;
}

/**
 * The master keys of the configuration (`PROTECT_MASTER_KEYS`) as a master key provider, the one
 * the key ring uses unless another is set (`masterKeys.use`): the first master key wraps
 * (AES-256-GCM, the binding as additional data), every listed one unwraps. Next to a key
 * management service it only unwraps what it wrapped before, until `keyRing.rewrap()` moved every
 * key; the list may then be empty.
 * @internal
 */
export interface EnvMasterKeyProvider extends MasterKeyProvider {
  /** The ids of the configured master keys, newest first; never the keys. */
  readonly ids: readonly string[];
  /**
   * Checks the configured master keys; with `isRequired`, that there is one.
   * @throws {DeveloperError} `leyyo.protect.no-master-key`, `leyyo.protect.invalid-master-key`.
   */
  check(isRequired: boolean): void;
}

class EnvMasterKeyProviderImpl implements EnvMasterKeyProvider {
  readonly name = 'env';
  readonly isRemote = false;

  get ids(): readonly string[] {
    return this._masters().map((m) => m.id);
  }

  check(isRequired: boolean): void {
    if (this._masters().length === 0 && isRequired) {
      throw this._none();
    }
  }

  owns(masterId: string): boolean {
    return this._masters().some((m) => m.id === masterId);
  }

  wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const masters = this._masters();
    const master = masters.find((m) => m.id === stayWith) ?? masters[0];
    if (master === undefined) {
      return Promise.reject(this._none());
    }
    return Promise.resolve({
      masterId: master.id,
      wrapped: protectCrypto.wrap(master.key, key, binding),
    });
  }

  unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    const master = this._masters().find((m) => m.id === wrapped.masterId);
    return Promise.resolve(
      master === undefined ? undefined : protectCrypto.unwrap(master.key, wrapped.wrapped, binding),
    );
  }

  private _none(): DeveloperError {
    return new DeveloperError('leyyo.protect.no-master-key', 'PROTECT_MASTER_KEYS is empty', {
      env: 'PROTECT_MASTER_KEYS',
      hint: 'The data keys are stored wrapped by a master key, so the store alone reads nothing; at least one master key is needed, from the configuration or from a key management service.',
      fix: 'Set PROTECT_MASTER_KEYS to the output of `openssl rand -base64 32`, from the secret store of the deployment; or set a provider: masterKeys.use(...).',
    });
  }

  /** The master keys of the config, checked; the first one wraps. */
  private _masters(): MasterKey[] {
    return config.get(ProtectConfig).masterKeys.map((text, index) => {
      const key = Buffer.from(text.trim(), 'base64');
      if (!BASE64.test(text.trim()) || key.length !== 32) {
        throw new DeveloperError(
          'leyyo.protect.invalid-master-key',
          `The master key ${String(index + 1)} of PROTECT_MASTER_KEYS is not 32 bytes in base64`,
          {
            env: 'PROTECT_MASTER_KEYS',
            index,
            hint: 'A master key is an AES-256 key: 32 random bytes, written in base64; master keys are separated by ;.',
            fix: 'Make one with `openssl rand -base64 32`; list several newest first: PROTECT_MASTER_KEYS=<new>;<old>.',
          },
        );
      }
      return { id: protectCrypto.masterIdOf(key), key };
    });
  }
}

/**
 * The master keys of the configuration.
 * @internal
 */
export const envMasterKeyProvider: EnvMasterKeyProvider = new EnvMasterKeyProviderImpl();
