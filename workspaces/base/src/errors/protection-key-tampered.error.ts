import { ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';
import { ProtectionKeyRevokedError } from './protection-key-revoked.error.ts';

/**
 * A protected payload was written with a key that is revoked and whose revocation was lifted in
 * the key store by someone who may write it: `revokedAt` was removed, or the record of the key
 * was put back as it was before the revocation. The key stays revoked and the payload is not
 * read; it is a `ProtectionKeyRevokedError`, so code that handles a revoked key handles it too.
 * The ids are in `keyRing.tampered`. No HTTP status.
 */
@ErrorDef(FQN, {
  message: 'The key {{keyId}} of the purpose {{purpose}} is revoked; its record was tampered with',
})
export class ProtectionKeyTamperedError extends ProtectionKeyRevokedError {}
