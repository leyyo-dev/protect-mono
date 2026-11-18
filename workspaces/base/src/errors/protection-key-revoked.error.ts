import { BaseError, ErrorDef } from '@leyyo/core';

/**
 * A protected payload was written with a key that has been revoked (`keyRing.revoke`): it is not
 * read any more, even when it is authentic. No HTTP status.
 */
@ErrorDef({
  message: 'The key {{keyId}} of the purpose {{purpose}} is revoked',
  fqn: 'leyyo.protect.ProtectionKeyRevokedError',
})
export class ProtectionKeyRevokedError extends BaseError {}
