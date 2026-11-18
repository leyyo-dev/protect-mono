import { BaseError, ErrorDef } from '@leyyo/core';

/**
 * A protected payload that cannot be read: not a payload of this format (cut, padded, of another
 * version), changed after it was written, written for another purpose (or another tenant's
 * purpose), or written with another key of the same id. These cases are one class on purpose: the
 * authentication tag of AES-GCM fails the same way for all of them, and telling them apart would
 * help an attacker. No HTTP status: a payload may come from a client (a cookie, a link) or from the
 * application's own database, so the caller decides what it means (a cookie that fails is treated
 * as missing; a field that fails is a 500).
 */
@ErrorDef({
  message: 'A protected payload of the purpose {{purpose}} cannot be read',
  fqn: 'leyyo.protect.ProtectedPayloadInvalidError',
})
export class ProtectedPayloadInvalidError extends BaseError {}
