import { Field } from '@leyyo/core';
import { Entity, PlainId, type EntityDocument } from '@leyyo/entity';

/**
 * A key of the data protection ring as it is stored: one record of the entity
 * `leyyo.protect.ProtectionKey` per key, its data key wrapped by a master key. Times are ISO 8601.
 * @see ISO 8601
 */
export interface ProtectionKeyRecord extends EntityDocument {
  /** The id of the key (1, 2, ...), the id of the record. */
  readonly id: number;
  /**
   * When the key was made (`createdAt` of the key; the record's own `createdAt` is the time of the
   * write, set by the repository).
   */
  readonly madeAt: string;
  readonly activatesAt: string;
  readonly expiresAt: string;
  readonly revokedAt?: string;
  readonly revokeReason?: string;
  /** The id of the master key that wraps it. */
  readonly masterId: string;
  /** The wrapped data key. */
  readonly wrapped: string;
}

/**
 * The entity of the keys of the data protection ring (`leyyo.protect.ProtectionKey`). Where its
 * records live is the application's record store (`ProtectEntity...configure({ store })`);
 * `leyyo run entity.schema` creates its collection.
 */
@Entity('leyyo.protect.ProtectionKey', { softDelete: false })
export class ProtectionKey {
  /** The id of the key. */
  @Field('leyyo.core.Integer')
  id!: number;
  /** When the key was made. */
  @Field('string')
  madeAt!: string;
  /** From when it protects new payloads. */
  @Field('string')
  activatesAt!: string;
  /** Until when it protects new payloads. */
  @Field('string')
  expiresAt!: string;
  /** When it was revoked. */
  @Field('string | undefined')
  revokedAt?: string;
  /** Why it was revoked. */
  @Field('string | undefined')
  revokeReason?: string;
  /** The id of the master key that wraps it (from `PROTECT_MASTER_KEYS`, no entity). */
  @Field('string')
  @PlainId()
  masterId!: string;
  /** The wrapped data key. */
  @Field('string')
  wrapped!: string;
}
