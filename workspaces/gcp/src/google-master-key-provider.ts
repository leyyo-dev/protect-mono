import { DeveloperError } from '@leyyo/core';
import type { KeyManagementServiceClient } from '@google-cloud/kms';
import {
  MasterKeyUnavailableError,
  type MasterKeyProvider,
  type WrappedDataKey,
} from '@leyyo/protect';

/** Options of `new GoogleMasterKeyProvider(...)`. */
export interface GoogleMasterKeyProviderOptions {
  /** The client of the application, with its credentials (`new KeyManagementServiceClient()`). */
  readonly client: Pick<KeyManagementServiceClient, 'encrypt' | 'decrypt'>;
  /**
   * The resource name of the symmetric key that wraps
   * (`projects/p/locations/l/keyRings/r/cryptoKeys/k`), without a version: Cloud KMS wraps with
   * the primary version.
   */
  readonly key: string;
  /** The names of keys that only unwrap, until `keyRing.rewrap()` moved every key to `key`. */
  readonly oldKeys?: readonly string[];
  /** The name of the provider, in front of its master ids; `gcp-kms` by default. */
  readonly name?: string;
}

/** The resource name of a key, without a version. */
const KEY_NAME = /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/;
const VERSIONS = '/cryptoKeyVersions/';
/** gRPC `INVALID_ARGUMENT`: what `decrypt` answers for a ciphertext that does not open. */
const INVALID_ARGUMENT = 3;
/** The longest master id a key store holds. */
const MASTER_ID_MAX = 255;

/**
 * Google Cloud KMS as the master key provider of `@leyyo/protect` (`masterKeys.use(...)`):
 * `encrypt` wraps a data key and `decrypt` unwraps it, with the binding of the key as the
 * additional authenticated data, so a wrapping opens only with the binding it was made with. The
 * master id is `gcp-kms:<name of the key version that wrapped>`; `decrypt` finds the version from
 * the ciphertext, so older versions unwrap while they are enabled, and `keyRing.rewrap()` moves
 * the keys to the primary version after a rotation.
 */
export class GoogleMasterKeyProvider implements MasterKeyProvider {
  readonly name: string;
  readonly isRemote = true;
  private readonly _keys: readonly string[];

  /**
   * Checks the key names.
   * @throws {DeveloperError} `leyyo.protect.gcp.invalid-key` for a name that is not a key's, or
   * one too long for the master id of a stored key.
   */
  constructor(private readonly _options: GoogleMasterKeyProviderOptions) {
    this.name = _options.name ?? 'gcp-kms';
    this._keys = [_options.key, ...(_options.oldKeys ?? [])];
    for (const key of this._keys) {
      // Room for the version number after the name.
      if (!KEY_NAME.test(key) || `${this.name}:${key}${VERSIONS}`.length + 10 > MASTER_ID_MAX) {
        throw new DeveloperError(
          'leyyo.protect.gcp.invalid-key',
          `The Cloud KMS key ${key} is not the resource name of a key`,
          {
            key,
            hint: 'The stored keys name the key version that wrapped them (at most 255 characters with the name of the provider); the key itself is named without a version.',
            fix: 'Give projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>.',
          },
        );
      }
    }
  }

  /** Whether the master id names a version of one of the configured keys. */
  owns(masterId: string): boolean {
    return this._keys.some((k) => masterId.startsWith(`${this.name}:${k}${VERSIONS}`));
  }

  /**
   * `encrypt` under the primary version of the wrapping key, or of the key of `stayWith`; Cloud
   * KMS does not let choose an older version.
   */
  async wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const name =
      stayWith !== undefined && this.owns(stayWith) ? this._keyOf(stayWith) : this._options.key;
    const use = {
      provider: this.name,
      masterId: `${this.name}:${name}`,
      operation: 'wrap',
    } as const;
    try {
      const [answer] = await this._options.client.encrypt({
        name,
        plaintext: key,
        additionalAuthenticatedData: Buffer.from(binding, 'utf8'),
      });
      const version = answer.name;
      const ciphertext = answer.ciphertext;
      if (
        typeof version !== 'string' ||
        !version.startsWith(`${name}${VERSIONS}`) ||
        ciphertext === null ||
        ciphertext === undefined ||
        ciphertext.length === 0
      ) {
        throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
      }
      return {
        masterId: `${this.name}:${version}`,
        wrapped: this._bytesOf(ciphertext).toString('base64url'),
      };
    } catch (e) {
      throw MasterKeyUnavailableError.about(use, e);
    }
  }

  /** `decrypt` with the key the master id names; `undefined` when it does not open. */
  async unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    const use = { provider: this.name, masterId: wrapped.masterId, operation: 'unwrap' } as const;
    try {
      const [answer] = await this._options.client.decrypt({
        name: this._keyOf(wrapped.masterId),
        ciphertext: Buffer.from(wrapped.wrapped, 'base64url'),
        additionalAuthenticatedData: Buffer.from(binding, 'utf8'),
      });
      if (answer.plaintext === null || answer.plaintext === undefined) {
        throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
      }
      return this._bytesOf(answer.plaintext);
    } catch (e) {
      if ((e as { readonly code?: unknown } | null)?.code === INVALID_ARGUMENT) {
        return undefined;
      }
      throw MasterKeyUnavailableError.about(use, e);
    }
  }

  /** The key of a master id: the name of its version without the version. */
  private _keyOf(masterId: string): string {
    const version = masterId.slice(this.name.length + 1);
    return version.slice(0, version.indexOf(VERSIONS));
  }

  /** Bytes of a field the client gives as bytes or as base64 text. */
  private _bytesOf(value: Uint8Array | string): Buffer {
    return typeof value === 'string' ? Buffer.from(value, 'base64') : Buffer.from(value);
  }
}
