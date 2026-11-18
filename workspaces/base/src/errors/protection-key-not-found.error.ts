import { BaseError, ErrorDef } from '@leyyo/core';

/**
 * A protected payload names a key the key ring does not hold (another application's key, a key
 * created by another pod a moment ago, a key dropped from the store), or the ring has no key to
 * protect with. A key created by another pod is found after the next refresh, which this error
 * starts in the background. No HTTP status.
 */
@ErrorDef({
  message: 'The key {{keyId}} of the purpose {{purpose}} is not in the key ring',
  fqn: 'leyyo.protect.ProtectionKeyNotFoundError',
})
export class ProtectionKeyNotFoundError extends BaseError {}
