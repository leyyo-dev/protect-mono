import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { DeveloperError } from '@leyyo/core';
import type { CryptographyClient } from '@azure/keyvault-keys';
import {
  MasterKeyUnavailableError,
  type MasterKeyProvider,
  type MasterKeyUse,
  type WrappedDataKey,
} from '@leyyo/protect';

/** What the provider calls of a `CryptographyClient` of one key version. */
export type AzureKeyCryptography = Pick<
  CryptographyClient,
  'wrapKey' | 'unwrapKey' | 'sign' | 'verify'
>;

/** Options of `new AzureMasterKeyProvider(...)`. */
export interface AzureMasterKeyProviderOptions {
  /**
   * Makes the client of a key or of one version of it, with the credential of the application:
   * `(keyId) => new CryptographyClient(keyId, new DefaultAzureCredential())`.
   */
  readonly cryptography: (keyId: string) => AzureKeyCryptography;
  /**
   * The id of the RSA key that wraps, without a version (`https://<vault>/keys/<name>`): Key Vault
   * wraps with its newest version. The key allows `wrapKey`, `unwrapKey`, `sign` and `verify`.
   */
  readonly key: string;
  /** The ids of keys that only unwrap, until `keyRing.rewrap()` moved every key to `key`. */
  readonly oldKeys?: readonly string[];
  /** The name of the provider, in front of its master ids; `azure-key-vault` by default. */
  readonly name?: string;
}

/** The id of a key without a version. */
const KEY_ID = /^https:\/\/[A-Za-z0-9.-]+\/keys\/[A-Za-z0-9-]+$/;
const WRAP = 'RSA-OAEP-256';
const SIGN = 'PS256';
const NONCE = 12;
const TAG = 16;
const KEY_BYTES = 32;
/** What the signature of a wrapping starts with, so it is never a signature of something else. */
const DOMAIN = 'leyyo.protect.azure.v1';

/**
 * Azure Key Vault as the master key provider of `@leyyo/protect` (`masterKeys.use(...)`), on an
 * RSA key of the vault. `wrapKey` (RSA-OAEP-256) has no additional data, and anyone who has the
 * public key can wrap, so the binding is built on top of it:
 *
 * ```
 * wrapped = W . C . S                       (base64url, joined with ".")
 * W = wrapKey(RSA-OAEP-256, k)              k: 256 random bits, made for this wrapping
 * C = AES-256-GCM(k, data key, additional data = binding)
 * S = sign(PS256, SHA-256(domain | key version id | binding | W | C))
 * ```
 *
 * The signature needs the private key, which never leaves the vault: a writer of the key store
 * can neither wrap a key of their own nor give a wrapping another binding. An unwrap checks the
 * signature first (`verify`) and unwraps only what holds. The master id is
 * `azure-key-vault:<id of the key version>`; older versions unwrap while they are enabled, and
 * `keyRing.rewrap()` moves the keys to the newest one after a rotation.
 */
export class AzureMasterKeyProvider implements MasterKeyProvider {
  readonly name: string;
  readonly isRemote = true;
  private readonly _keys: readonly string[];

  /**
   * Checks the key ids.
   * @throws {DeveloperError} `leyyo.protect.azure.invalid-key` for an id with a version or of
   * another form.
   */
  constructor(private readonly _options: AzureMasterKeyProviderOptions) {
    this.name = _options.name ?? 'azure-key-vault';
    this._keys = [_options.key, ...(_options.oldKeys ?? [])];
    for (const key of this._keys) {
      if (!KEY_ID.test(key)) {
        throw new DeveloperError(
          'leyyo.protect.azure.invalid-key',
          `The Key Vault key ${key} is not the id of a key without a version`,
          {
            key,
            hint: 'New data keys are wrapped with the newest version of the key; the stored keys name the version that wrapped them.',
            fix: 'Give https://<vault>.vault.azure.net/keys/<name>, without the version at its end.',
          },
        );
      }
    }
  }

  /** Whether the master id names a version of one of the configured keys. */
  owns(masterId: string): boolean {
    return this._keys.some((k) => masterId.startsWith(`${this.name}:${k}/`));
  }

  /** Wraps with the newest version of the wrapping key, or with the version of `stayWith`. */
  async wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const keyId =
      stayWith !== undefined && this.owns(stayWith) ? this._versionOf(stayWith) : this._options.key;
    const use = {
      provider: this.name,
      masterId: `${this.name}:${keyId}`,
      operation: 'wrap',
    } as const;
    const inner = randomBytes(KEY_BYTES);
    try {
      const wrapped = await this._options.cryptography(keyId).wrapKey(WRAP, inner);
      const version = wrapped.keyID;
      if (!version?.startsWith(`${keyId.split('/').slice(0, 5).join('/')}/`)) {
        throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
      }
      const sealed = this._seal(inner, key, binding);
      // The same version signs: the master id names one version for both.
      const signed = await this._options
        .cryptography(version)
        .sign(SIGN, this._digest(version, binding, wrapped.result, sealed));
      return {
        masterId: `${this.name}:${version}`,
        wrapped: [wrapped.result, sealed, signed.result]
          .map((b) => Buffer.from(b).toString('base64url'))
          .join('.'),
      };
    } catch (e) {
      throw MasterKeyUnavailableError.about(use, e);
    } finally {
      inner.fill(0);
    }
  }

  /**
   * Checks the signature, then unwraps; `undefined` when the wrapping is not of this form, its
   * signature does not hold for this binding and key version, or it does not open.
   */
  async unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    const parts = wrapped.wrapped.split('.').map((p) => Buffer.from(p, 'base64url'));
    const [outer, sealed, signature] = parts;
    if (
      parts.length !== 3 ||
      outer === undefined ||
      sealed?.length !== NONCE + KEY_BYTES + TAG ||
      signature === undefined
    ) {
      return undefined;
    }
    const version = this._versionOf(wrapped.masterId);
    const use: MasterKeyUse = {
      provider: this.name,
      masterId: wrapped.masterId,
      operation: 'unwrap',
    };
    try {
      const client = this._options.cryptography(version);
      const checked = await client.verify(
        SIGN,
        this._digest(version, binding, outer, sealed),
        signature,
      );
      if (!checked.result) {
        return undefined;
      }
      const inner = Buffer.from((await client.unwrapKey(WRAP, outer)).result);
      try {
        return inner.length === KEY_BYTES ? this._open(inner, sealed, binding) : undefined;
      } finally {
        inner.fill(0);
      }
    } catch (e) {
      throw MasterKeyUnavailableError.about(use, e);
    }
  }

  /** The id of the key version of a master id. */
  private _versionOf(masterId: string): string {
    return masterId.slice(this.name.length + 1);
  }

  /** What is signed: every part with its length in front, so no two wrappings share a digest. */
  private _digest(version: string, binding: string, outer: Uint8Array, sealed: Uint8Array): Buffer {
    const hash = createHash('sha256');
    for (const part of [
      Buffer.from(DOMAIN, 'utf8'),
      Buffer.from(version, 'utf8'),
      Buffer.from(binding, 'utf8'),
      outer,
      sealed,
    ]) {
      const length = Buffer.alloc(4);
      length.writeUInt32BE(part.length, 0);
      hash.update(length).update(part);
    }
    return hash.digest();
  }

  /** AES-256-GCM of the data key under the inner key: nonce, ciphertext, tag. */
  private _seal(inner: Buffer, key: Uint8Array, binding: string): Buffer {
    const nonce = randomBytes(NONCE);
    const cipher = createCipheriv('aes-256-gcm', inner, nonce);
    cipher.setAAD(Buffer.from(binding, 'utf8'));
    const body = Buffer.concat([cipher.update(key), cipher.final()]);
    return Buffer.concat([nonce, body, cipher.getAuthTag()]);
  }

  private _open(inner: Buffer, sealed: Buffer, binding: string): Buffer | undefined {
    try {
      const decipher = createDecipheriv('aes-256-gcm', inner, sealed.subarray(0, NONCE));
      decipher.setAAD(Buffer.from(binding, 'utf8'));
      decipher.setAuthTag(sealed.subarray(sealed.length - TAG));
      return Buffer.concat([
        decipher.update(sealed.subarray(NONCE, sealed.length - TAG)),
        decipher.final(),
      ]);
    } catch {
      return undefined;
    }
  }
}
