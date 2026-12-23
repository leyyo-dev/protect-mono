import { BadRequestError, DeveloperError } from '@leyyo/core';
import { httpClients } from '@leyyo/http';
import {
  MasterKeyUnavailableError,
  type MasterKeyProvider,
  type MasterKeyUse,
  type WrappedDataKey,
} from '@leyyo/protect';

/** Options of `new VaultMasterKeyProvider(...)`. */
export interface VaultMasterKeyProviderOptions {
  /**
   * The name of the HTTP client of Vault or OpenBao, attached by the application with the server's
   * address and its token (`headers: { 'X-Vault-Token': ... }`, or a `signer` that reads a renewed
   * one); the client is looked up at every call.
   */
  readonly client: string;
  /**
   * The name of the transit key that wraps, of the type `aes256-gcm96` (or `aes128-gcm96`,
   * `chacha20-poly1305`): the types that take associated data. Not a derived or convergent key.
   */
  readonly key: string;
  /** The names of keys that only unwrap, until `keyRing.rewrap()` moved every key to `key`. */
  readonly oldKeys?: readonly string[];
  /** The mount of the transit engine; `transit` by default. */
  readonly mount?: string;
  /** The name of the provider, in front of its master ids; `vault-transit` by default. */
  readonly name?: string;
}

/** The answer of `POST /v1/{mount}/encrypt/{key}` and of `.../decrypt/{key}`, the parts read. */
interface TransitAnswer {
  readonly data?: { readonly ciphertext?: unknown; readonly plaintext?: unknown };
}

/** A name of a mount or a key: one path segment. */
const SEGMENT = /^[A-Za-z0-9._-]+$/;
/** A transit ciphertext: `vault:v<version>:<base64>`. */
const CIPHERTEXT = /^vault:v(\d+):[A-Za-z0-9+/]+={0,2}$/;
/**
 * What the server says in a 400 of `decrypt` when the key is the trouble and not the ciphertext:
 * the transit key is not there (`encryption key not found`), or it is of a kind that cannot open
 * a wrapping of this provider (a derived key: `missing 'context' for key derivation`; a key
 * without associated data: `'associated_data' provided for non-AEAD cipher suite rsa-2048`).
 */
const KEY_GONE = /encryption key not found/i;
const KEY_UNUSABLE = /key derivation|non-AEAD/i;

/**
 * The transit engine of HashiCorp Vault or OpenBao as the master key provider of `@leyyo/protect`
 * (`masterKeys.use(...)`): `encrypt` wraps a data key and `decrypt` unwraps it, with the binding
 * of the key as the `associated_data` of the AEAD, so a wrapping opens only with the binding it
 * was made with. The master id is `vault-transit:<mount>/<key>:v<version>`; a rotated key
 * (`transit/keys/<key>/rotate`) still unwraps its older versions down to `min_decryption_version`,
 * and `keyRing.rewrap()` moves the keys to the newest one.
 *
 * A server that does not know `associated_data` would ignore it and bind nothing: the first wrap
 * of a process therefore opens what it made with another binding, and refuses to go on when that
 * works (`leyyo.protect.vault.binding-ignored`).
 */
export class VaultMasterKeyProvider implements MasterKeyProvider {
  readonly name: string;
  readonly isRemote = true;
  private readonly _mount: string;
  private readonly _keys: readonly string[];
  /** Whether this process has seen the server refuse another binding. */
  private _isBindingChecked = false;

  /**
   * Checks the names.
   * @throws {DeveloperError} `leyyo.protect.vault.invalid-name` for a mount or a key that is not
   * one path segment.
   */
  constructor(private readonly _options: VaultMasterKeyProviderOptions) {
    this.name = _options.name ?? 'vault-transit';
    this._mount = _options.mount ?? 'transit';
    this._keys = [_options.key, ...(_options.oldKeys ?? [])];
    for (const name of [this._mount, ...this._keys]) {
      if (!SEGMENT.test(name)) {
        throw new DeveloperError(
          'leyyo.protect.vault.invalid-name',
          `The transit mount or key ${name} is not a plain name`,
          {
            name,
            hint: 'The mount and the key are one segment each of /v1/<mount>/encrypt/<key>, and part of the master id of every stored key.',
            fix: 'Use letters, digits, ".", "_" and "-": { mount: "transit", key: "shop-protect" }.',
          },
        );
      }
    }
  }

  /** Whether the master id names a version of one of the configured keys of the mount. */
  owns(masterId: string): boolean {
    return this._partsOf(masterId) !== undefined;
  }

  /** `encrypt` with the newest version of the wrapping key, or with the version of `stayWith`. */
  async wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const stay = stayWith === undefined ? undefined : this._partsOf(stayWith);
    const name = stay?.key ?? this._options.key;
    const use = {
      provider: this.name,
      masterId: `${this.name}:${this._mount}/${name}`,
      operation: 'wrap',
    } as const;
    let ciphertext: unknown;
    try {
      const reply = await httpClients
        .get(this._options.client)
        .post<TransitAnswer>(`/v1/${this._mount}/encrypt/${name}`, {
          plaintext: Buffer.from(key).toString('base64'),
          associated_data: Buffer.from(binding, 'utf8').toString('base64'),
          ...(stay === undefined ? {} : { key_version: stay.version }),
        });
      ciphertext = (reply.body as TransitAnswer | null | undefined)?.data?.ciphertext;
    } catch (e) {
      throw MasterKeyUnavailableError.about(use, e);
    }
    const version = typeof ciphertext === 'string' ? CIPHERTEXT.exec(ciphertext)?.[1] : undefined;
    if (typeof ciphertext !== 'string' || version === undefined) {
      throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
    }
    const wrapped = { masterId: `${use.masterId}:v${version}`, wrapped: ciphertext };
    await this._checkBinding(wrapped, binding);
    return wrapped;
  }

  /**
   * `decrypt` with the key the master id names; `undefined` when the ciphertext is not of the
   * version the master id names, or the server refuses it (400: the tag does not hold, the
   * ciphertext is not one, its version is below `min_decryption_version` or above the newest).
   * @throws {MasterKeyUnavailableError} also for a 400 that is about the key and not the
   * ciphertext: the transit key is gone (`key-not-found`) or of a kind that cannot open it
   * (`key-unusable`).
   */
  async unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    const parts = this._partsOf(wrapped.masterId);
    if (parts === undefined || CIPHERTEXT.exec(wrapped.wrapped)?.[1] !== String(parts.version)) {
      return undefined;
    }
    const use = { provider: this.name, masterId: wrapped.masterId, operation: 'unwrap' } as const;
    return this._decrypt(use, parts.key, wrapped.wrapped, binding);
  }

  private async _decrypt(
    use: MasterKeyUse,
    key: string,
    ciphertext: string,
    binding: string,
  ): Promise<Buffer | undefined> {
    let plaintext: unknown;
    try {
      const reply = await httpClients
        .get(this._options.client)
        .post<TransitAnswer>(`/v1/${this._mount}/decrypt/${key}`, {
          ciphertext,
          associated_data: Buffer.from(binding, 'utf8').toString('base64'),
        });
      plaintext = (reply.body as TransitAnswer | null | undefined)?.data?.plaintext;
    } catch (e) {
      if (e instanceof BadRequestError) {
        const reason = this._keyTroubleOf(e);
        if (reason === undefined) {
          return undefined;
        }
        // The key of a master id is one of the configured ones, so a changed record cannot
        // bring this about: it is the server's key that is missing or of the wrong kind.
        throw new MasterKeyUnavailableError({ ...use, reason, serviceStatus: 400 });
      }
      throw MasterKeyUnavailableError.about(use, e);
    }
    if (typeof plaintext !== 'string') {
      throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
    }
    return Buffer.from(plaintext, 'base64');
  }

  /**
   * Why a 400 of `decrypt` is about the key and not the ciphertext, from the `errors` of the
   * answer; `undefined` when it is about the ciphertext ("does not open").
   */
  private _keyTroubleOf(refused: BadRequestError): 'key-not-found' | 'key-unusable' | undefined {
    const body = refused.sensitive['body'] as { readonly errors?: unknown } | null | undefined;
    const errors = Array.isArray(body?.errors) ? body.errors : [];
    const said = errors.filter((e): e is string => typeof e === 'string').join('\n');
    if (KEY_GONE.test(said)) {
      return 'key-not-found';
    }
    return KEY_UNUSABLE.test(said) ? 'key-unusable' : undefined;
  }

  /**
   * Once per process: what was just wrapped must not open with another binding.
   * @throws {DeveloperError} `leyyo.protect.vault.binding-ignored`.
   */
  private async _checkBinding(wrapped: WrappedDataKey, binding: string): Promise<void> {
    if (this._isBindingChecked) {
      return;
    }
    const parts = this._partsOf(wrapped.masterId);
    const opened = await this._decrypt(
      { provider: this.name, masterId: wrapped.masterId, operation: 'unwrap' },
      parts?.key ?? this._options.key,
      wrapped.wrapped,
      `${binding}|not-this-binding`,
    );
    opened?.fill(0);
    if (opened !== undefined) {
      throw new DeveloperError(
        'leyyo.protect.vault.binding-ignored',
        `The transit key of ${wrapped.masterId} ignores the associated data`,
        {
          masterId: wrapped.masterId,
          hint: 'A data key wrapped for one binding opened with another: the server does not know associated_data (an old version), or the key is of a type without it. A writer of the key store could then move a wrapping to another record, or open a revoked key as a live one.',
          fix: 'Use a transit key of the type aes256-gcm96 on a server that takes associated_data (vault write transit/keys/<key> type=aes256-gcm96).',
        },
      );
    }
    this._isBindingChecked = true;
  }

  /** The key and the version of a master id of this provider and mount. */
  private _partsOf(
    masterId: string,
  ): { readonly key: string; readonly version: number } | undefined {
    const prefix = `${this.name}:${this._mount}/`;
    const match = masterId.startsWith(prefix)
      ? /^([^:]+):v(\d+)$/.exec(masterId.slice(prefix.length))
      : null;
    const key = match?.[1];
    return key === undefined || !this._keys.includes(key)
      ? undefined
      : { key, version: Number(match?.[2]) };
  }
}
