import { BaseError, ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * A protected payload that was written with an end (`expiresAt` or `ttlMs` of `protect`) and is
 * read after it. Its content was authentic; only its time is over. No HTTP status, like
 * `ProtectedPayloadInvalidError`: the caller decides (a link of a password reset that is too old
 * is a page that says so).
 */
@ErrorDef(FQN, {
  message: 'A protected payload of the purpose {{purpose}} expired at {{expiredAt}}',
})
export class ProtectedPayloadExpiredError extends BaseError {}
