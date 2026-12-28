import './leyyo/guard.ts';

export { ProtectMemoryConfig } from './config/protect-memory.config.ts';
export { ProtectConfig } from './config/protect.config.ts';
export {
  dataProtection,
  DATA_PROTECTION_DEFAULT_NAME,
  DATA_PROTECTION_KEY,
  type DataProtection,
  type DataProtectionAttachOptions,
} from './data-protection.ts';
export {
  MasterKeyUnavailableError,
  type MasterKeyUse,
} from './errors/master-key-unavailable.error.ts';
export { ProtectedPayloadExpiredError } from './errors/protected-payload-expired.error.ts';
export { ProtectedPayloadInvalidError } from './errors/protected-payload-invalid.error.ts';
export { ProtectedTextMalformedError } from './errors/protected-text-malformed.error.ts';
export { ProtectionKeyNotFoundError } from './errors/protection-key-not-found.error.ts';
export { ProtectionKeyRevokedError } from './errors/protection-key-revoked.error.ts';
export { ProtectionKeyTamperedError } from './errors/protection-key-tampered.error.ts';
export { ProtectionHost } from './host.ts';
export {
  keyRing,
  type CreateKeyOptions,
  type KeyRing,
  type KeyRingBroadcast,
  type KeyRingListener,
  type KeysChanged,
} from './key-ring.ts';
export type {
  ProtectionKeyChanges,
  ProtectionKeyInfo,
  ProtectionKeyStore,
  StoredProtectionKey,
} from './key-store.ts';
export { ProtectSettings } from './protect.settings.ts';
export type { MasterKeyProvider, WrappedDataKey } from './master-key-provider.ts';
export { masterKeys, type MasterKeys, type MasterKeysUseOptions } from './master-keys.ts';
export type { ProtectOptions, Protector } from './protector.ts';
