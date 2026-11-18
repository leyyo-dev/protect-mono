import './guard.ts';

export { ProtectConfig } from './config/protect.config.ts';
export {
  dataProtection,
  DATA_PROTECTION_KEY,
  type DataProtection,
  type DataProtectionOptions,
} from './data-protection.ts';
export { ProtectedPayloadExpiredError } from './errors/protected-payload-expired.error.ts';
export { ProtectedPayloadInvalidError } from './errors/protected-payload-invalid.error.ts';
export { ProtectionKeyNotFoundError } from './errors/protection-key-not-found.error.ts';
export { ProtectionKeyRevokedError } from './errors/protection-key-revoked.error.ts';
export { ProtectionHost } from './host.ts';
export { keyRing, type CreateKeyOptions, type KeyRing, type KeyRingListener } from './key-ring.ts';
export type {
  ProtectionKeyChanges,
  ProtectionKeyInfo,
  ProtectionKeyStore,
  StoredProtectionKey,
} from './key-store.ts';
export { ProtectSettings } from './protect.settings.ts';
export type { ProtectOptions, Protector } from './protector.ts';
