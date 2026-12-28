import { BaseError, ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * A protected payload was written with a key that has been revoked (`keyRing.revoke`): it is not
 * read any more, even when it is authentic. No HTTP status.
 */
@ErrorDef(FQN, {
  message: 'The key {{keyId}} of the purpose {{purpose}} is revoked',
})
export class ProtectionKeyRevokedError extends BaseError {}
