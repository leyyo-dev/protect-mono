/**
 * What the key ring tells about one of its keys; never the key itself. Times are ISO 8601 in UTC.
 * @see ISO 8601
 */
export interface ProtectionKeyInfo {
  /**
   * The id of the key: 1 for the first key of a ring, one more for every next one. It travels in
   * every payload, so an old payload finds its key after a rotation.
   */
  readonly id: number;
  /** When the key was made. */
  readonly createdAt: string;
  /** From when the key protects new payloads (it unprotects from its creation). */
  readonly activatesAt: string;
  /** Until when the key protects new payloads; it still unprotects after it, until it is revoked. */
  readonly expiresAt: string;
  /** When the key was revoked; its payloads are not read any more. */
  readonly revokedAt?: string;
  /** Why it was revoked, as given to `keyRing.revoke`. */
  readonly revokeReason?: string;
  /** The id of the master key that wraps it (`ProtectConfig.masterKeys`), never the master key. */
  readonly masterId: string;
}

/**
 * A key as a store keeps it: its data key wrapped (AES-256-GCM) by a master key, so the store
 * never holds a key in clear.
 */
export interface StoredProtectionKey extends ProtectionKeyInfo {
  /** The data key, wrapped: base64url of the nonce, the encrypted key and the tag. */
  readonly wrapped: string;
}

/** The fields of a stored key that change after it is made: its revocation and its wrapping. */
export type ProtectionKeyChanges = Partial<
  Pick<StoredProtectionKey, 'revokedAt' | 'revokeReason' | 'wrapped' | 'masterId'>
>;

/**
 * Where the keys of the ring are kept, shared by every pod of the application: the record store
 * of `@leyyo/protect-entity` (`ProtectEntity`), a memory store (`dataProtection.attachMemory()`),
 * or a class of the application (`dataProtection.attach('main', store)`). The store is never
 * asked to delete a key: old payloads need their keys.
 */
export interface ProtectionKeyStore {
  /** Every key of the ring. */
  list(): Promise<readonly StoredProtectionKey[]>;
  /**
   * Adds a key when no key has its id yet: `true` when it was added, `false` when another pod
   * added a key with the id first. Two pods that make a key at once both try the same next id, so
   * only one of them adds it and the ring never gets two keys for the same turn.
   */
  insert(key: StoredProtectionKey): Promise<boolean>;
  /** Changes a key: revokes it, or wraps it again with another master key. */
  update(id: number, changes: ProtectionKeyChanges): Promise<void>;
}
