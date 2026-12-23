/**
 * A data key as a master key provider wrapped it: what a key store keeps of it
 * (`StoredProtectionKey.masterId` and `wrapped`).
 */
export interface WrappedDataKey {
  /**
   * The id of the wrapping key, with the version that wrapped when the provider has versions
   * (`aws-kms:arn:aws:kms:...`, `vault-transit:transit/shop:v3`); never key material. At most 255
   * characters, the room every key store gives it.
   */
  readonly masterId: string;
  /** The wrapped data key as text, at most 2000 characters; only the provider reads it. */
  readonly wrapped: string;
}

/**
 * Where the master keys of data protection live: it wraps the data keys of the key ring before
 * they are stored and unwraps them when the ring loads. The master keys of the configuration
 * (`PROTECT_MASTER_KEYS`) are the built-in one; a key management service (`@leyyo/protect-aws`,
 * `@leyyo/protect-gcp`, `@leyyo/protect-azure`, `@leyyo/protect-vault`, or a class of the
 * application) is set with `masterKeys.use(provider)`.
 *
 * What every provider keeps:
 *
 * - **The binding is authenticated.** A wrapping opens only with the binding it was made with (the
 *   id and the times of the key, and that it is revoked), and only the provider's key makes one: a
 *   writer of the key store can neither move a wrapping to another record, nor open a revoked key
 *   as a live one, nor wrap a key of their own. A service without additional data builds this on
 *   top of what it has, or the provider is not written.
 * - **Never another key.** `unwrap` answers `undefined` only when the service says that the
 *   wrapping does not open with this binding and this key. Every other failure (unreachable,
 *   throttled, access denied, key disabled) is a `MasterKeyUnavailableError`; it never tries
 *   another key and never answers with a guess.
 * - **No key material** in logs, errors or ids.
 */
export interface MasterKeyProvider {
  /** The name of the provider in logs and errors: `env`, `aws-kms`, `vault-transit`, ... */
  readonly name: string;
  /**
   * Whether wrapping and unwrapping leave the process (a network call). The key ring then keeps an
   * unwrapped data key in memory for at most `ProtectSettings.unwrapCacheMs` before it asks again.
   */
  readonly isRemote: boolean;
  /** Whether the wrapping key of this id is one of this provider's keys. */
  owns(masterId: string): boolean;
  /**
   * Wraps a data key, bound to `binding`: with the newest wrapping key, or, with `stayWith` (the
   * `masterId` of a wrapping of this provider, when a revocation is sealed), with that same key,
   * so a key changes its wrapping key only in `keyRing.rewrap()`. A service that always wraps
   * with the newest version of a key may answer with a newer version of the same key.
   * @throws {MasterKeyUnavailableError} when the key cannot be used now.
   */
  wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey>;
  /**
   * Unwraps a data key with the wrapping key that `masterId` names (an older version included);
   * `undefined` when the wrapping does not open with this binding and that key.
   * @throws {MasterKeyUnavailableError} when the key cannot be used now.
   */
  unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined>;
}
