import { testResets } from '@leyyo/core';
import { keyRing, ringAccess, type KeyRing } from './key-ring.ts';
import type { ProtectionKeyStore } from './key-store.ts';
import { protectorTool, type Protector } from './protector.ts';

/**
 * The key under which `dataProtection` is kept on `globalThis`, for packages that have
 * `@leyyo/protect` as an optional peer and must not import it (`@leyyo/caller-cookie`,
 * `@leyyo/entity`): `globalThis[Symbol.for(DATA_PROTECTION_KEY)]`.
 */
export const DATA_PROTECTION_KEY = '@leyyo/protect/protection';

/** How data protection is set up: `dataProtection.configure({ store })`. */
export interface DataProtectionOptions {
  /** Where the keys of the ring are kept, shared by every pod. */
  readonly store: ProtectionKeyStore;
}

/**
 * Data protection: protectors by purpose over a key ring that rotates
 * (`dataProtection.forPurpose('caller.cookie').protect(value)`).
 */
export interface DataProtection {
  /** The key ring: its keys, rotation, revocation. */
  readonly keyRing: KeyRing;
  /** Whether a store has been set; the packages that use protection check it at start. */
  readonly isConfigured: boolean;
  /** Whether the key ring has been loaded, so payloads can be protected. */
  readonly isReady: boolean;
  /** Sets the store of the keys, before the application starts. */
  configure(options: DataProtectionOptions): void;
  /**
   * A protector of a purpose; a payload is read only by a protector of the same purposes.
   * @throws {DeveloperError} `leyyo.protect.invalid-purpose`.
   */
  forPurpose(purpose: string): Protector;
  /** Forgets the store and the keys. Only for tests. */
  $testReset(): void;
}

class DataProtectionImpl implements DataProtection {
  readonly keyRing: KeyRing = keyRing;

  get isConfigured(): boolean {
    return ringAccess.hasStore();
  }

  get isReady(): boolean {
    return keyRing.isLoaded;
  }

  configure(options: DataProtectionOptions): void {
    ringAccess.useStore(options.store);
  }

  forPurpose(purpose: string): Protector {
    return protectorTool.of(purpose);
  }

  $testReset(): void {
    keyRing.$testReset();
  }
}

/** Data protection of the process: `dataProtection.forPurpose('com.acme.invite').protect(id)`. */
export const dataProtection: DataProtection = new DataProtectionImpl();

// Found by the packages that have @leyyo/protect as an optional peer, without importing it.
(globalThis as Record<symbol, unknown>)[Symbol.for(DATA_PROTECTION_KEY)] = dataProtection;

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.data-protection', () => {
  dataProtection.$testReset();
});
