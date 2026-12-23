import { config, deployment, DeveloperError, developerWarnings, testResets } from '@leyyo/core';
import { ProtectMemoryConfig } from './config/protect-memory.config.ts';
import { keyRing, ringAccess, type KeyRing } from './key-ring.ts';
import type { ProtectionKeyStore } from './key-store.ts';
import { MemoryKeyStore } from './memory-key-store.ts';
import { protectorTool, type Protector } from './protector.ts';

/**
 * The key under which `dataProtection` is kept on `globalThis`, for packages that have
 * `@leyyo/protect` as an optional peer and must not import it (`@leyyo/caller-cookie`,
 * `@leyyo/entity`): `globalThis[Symbol.for(DATA_PROTECTION_KEY)]`.
 */
export const DATA_PROTECTION_KEY = '@leyyo/protect/protection';

/** The name of the key store the key ring reads, and `dataProtection.get()` answers. */
export const DATA_PROTECTION_DEFAULT_NAME = 'main';

/** How a key store is attached: the exception of a memory store. */
export interface DataProtectionAttachOptions {
  /**
   * Lets a memory key store run outside `development` and `test`, with the reason: its keys are
   * gone when the pod ends, and with them every payload protected with them; every pod has keys
   * of its own. `PROTECT_MEMORY_REASON` does the same for every memory key store.
   */
  readonly memory?: { readonly reason: string };
}

/**
 * Data protection: protectors by purpose over a key ring that rotates
 * (`dataProtection.forPurpose('caller.cookie').protect(value)`). The keys live in the store the
 * application attaches (`ProtectEntity.create().configure({ store: 'main' }).attach()` of
 * `@leyyo/protect-entity`); the key ring reads `main`.
 */
export interface DataProtection {
  /** The key ring: its keys, rotation, revocation. */
  readonly keyRing: KeyRing;
  /**
   * Whether a `main` key store is attached (a memory one too); the packages that use protection
   * check it at start.
   */
  readonly isConfigured: boolean;
  /** Whether the key ring has been loaded, so payloads can be protected. */
  readonly isReady: boolean;
  /** The names of the attached key stores. */
  readonly names: readonly string[];
  /**
   * Adds a key store by name; the setups of the store packages call it
   * (`ProtectEntity.create().configure({ store: 'main' }).attach()`). The key ring reads `main`.
   * @throws {DeveloperError} `leyyo.protect.name-taken` for a name attached before;
   * `leyyo.protect.invalid-name` for a name that is not kebab-case.
   */
  attach(
    name: string,
    store: ProtectionKeyStore,
    options?: DataProtectionAttachOptions,
  ): ProtectionKeyStore;
  /**
   * Adds a memory key store (`MemoryKeyStore`): a warning in `development` and `test`, refused
   * elsewhere without `memory: { reason }` or `PROTECT_MEMORY_REASON` when the ring first reads
   * it. `dataProtection.get()` makes `main` so by itself.
   * @throws {DeveloperError} like `attach`.
   */
  attachMemory(name?: string, options?: DataProtectionAttachOptions): ProtectionKeyStore;
  /**
   * The key store of a name (`main` by default). Without an attached `main`, a memory one is made
   * for it.
   * @throws {DeveloperError} `leyyo.protect.unknown` for another name never attached;
   * `leyyo.protect.memory-refused` for a memory store outside `development` and `test` without
   * a reason, so the load of the key ring fails at bootstrap.
   */
  get(name?: string): ProtectionKeyStore;
  /** The key store of a name, or `undefined`; makes none. */
  find(name?: string): ProtectionKeyStore | undefined;
  /**
   * A protector of a purpose; a payload is read only by a protector of the same purposes.
   * @throws {DeveloperError} `leyyo.protect.invalid-purpose`.
   */
  forPurpose(purpose: string): Protector;
  /** Forgets the stores and the keys. Only for tests. */
  $testReset(): void;
}

const NAME = /^[a-z][a-z0-9-]{0,62}$/;

/** An attached key store. */
interface Entry {
  readonly store: ProtectionKeyStore;
  readonly options: DataProtectionAttachOptions;
  readonly isMemory: boolean;
  /** Set once a memory store was checked against the environment. */
  isChecked: boolean;
}

class DataProtectionImpl implements DataProtection {
  readonly keyRing: KeyRing = keyRing;
  private readonly _stores = new Map<string, Entry>();

  get isConfigured(): boolean {
    return this._stores.has(DATA_PROTECTION_DEFAULT_NAME);
  }

  get isReady(): boolean {
    return keyRing.isLoaded;
  }

  get names(): readonly string[] {
    return [...this._stores.keys()];
  }

  attach(
    name: string,
    store: ProtectionKeyStore,
    options: DataProtectionAttachOptions = {},
  ): ProtectionKeyStore {
    return this._add(name, store, options, false).store;
  }

  attachMemory(
    name = DATA_PROTECTION_DEFAULT_NAME,
    options: DataProtectionAttachOptions = {},
  ): ProtectionKeyStore {
    return this._add(name, new MemoryKeyStore(), options, true).store;
  }

  get(name = DATA_PROTECTION_DEFAULT_NAME): ProtectionKeyStore {
    let entry = this._stores.get(name);
    const isMade = entry === undefined;
    if (entry === undefined) {
      if (name !== DATA_PROTECTION_DEFAULT_NAME) {
        throw new DeveloperError('leyyo.protect.unknown', `No key store ${name}`, {
          name,
          known: this.names,
          fix: `Attach it at start, e.g. ProtectEntity.create('${name}').configure({ store: 'main' }).attach() of @leyyo/protect-entity.`,
        });
      }
      entry = this._add(name, new MemoryKeyStore(), {}, true);
    }
    if (entry.isMemory && !entry.isChecked) {
      try {
        this._checkMemory(name, entry);
      } catch (e) {
        if (isMade) {
          // A refused main made here is not kept: `isConfigured` stays false.
          this._stores.delete(name);
        }
        throw e;
      }
    }
    return entry.store;
  }

  find(name = DATA_PROTECTION_DEFAULT_NAME): ProtectionKeyStore | undefined {
    return this._stores.get(name)?.store;
  }

  forPurpose(purpose: string): Protector {
    return protectorTool.of(purpose);
  }

  $testReset(): void {
    this._stores.clear();
    keyRing.$testReset();
  }

  private _add(
    name: string,
    store: ProtectionKeyStore,
    options: DataProtectionAttachOptions,
    isMemory: boolean,
  ): Entry {
    if (!NAME.test(name)) {
      throw new DeveloperError(
        'leyyo.protect.invalid-name',
        `The key store name ${name} is not kebab-case`,
        {
          name,
          fix: "Name it in lowercase kebab-case, e.g. 'main'.",
        },
      );
    }
    if (this._stores.has(name)) {
      throw new DeveloperError(
        'leyyo.protect.name-taken',
        `The key store ${name} is attached already`,
        {
          name,
          hint: 'The keys of a ring live in one store shared by every pod; a second store would split them.',
          fix: 'Attach each key store once, in the setup of the application.',
        },
      );
    }
    const entry: Entry = { store, options, isMemory, isChecked: false };
    this._stores.set(name, entry);
    return entry;
  }

  /**
   * A warning in `development` and `test`; elsewhere a reason, since the keys of a memory store
   * are gone with the pod and so is every payload protected with them. The entry is marked once
   * it passed, so each store is checked, and logged, once.
   */
  private _checkMemory(name: string, entry: Entry): void {
    const environment = deployment.environment;
    if (environment === 'development' || environment === 'test') {
      developerWarnings.warn(
        'leyyo.protect.memory',
        `The key store ${name} keeps the keys of data protection in memory`,
        {
          name,
          hint: 'A memory key store loses its keys when the pod ends: cookies, encrypted fields and signed links protected with them can no longer be read, and every pod has keys of its own. Outside development and test it needs a reason.',
          fix: `Attach a store: ProtectEntity.create('${name}').configure({ store: 'main' }).attach() of @leyyo/protect-entity.`,
        },
      );
      entry.isChecked = true;
      return;
    }
    if (!config.isLoaded) {
      // A read before the config stage: the variable cannot be read yet, so the check waits for
      // the next read of the store.
      return;
    }
    // The option first, the variable second; an empty text of one never hides the other.
    const reason = [entry.options.memory?.reason, config.get(ProtectMemoryConfig).reason].find(
      (i) => typeof i === 'string' && i.trim() !== '',
    );
    if (reason === undefined) {
      throw new DeveloperError(
        'leyyo.protect.memory-refused',
        `The key store ${name} would keep the keys of data protection in memory in ${environment}`,
        {
          name,
          environment,
          hint: 'A memory key store loses its keys when the pod ends, so every payload protected with them can no longer be read, and every pod has keys of its own; it runs outside development and test only with a stated reason.',
          fix: `For an application that runs one pod, state why memory is fine; one line is enough:\nPROTECT_MEMORY_REASON='one pod'\n(or dataProtection.attachMemory('${name}', { memory: { reason: 'one pod' } })). With several pods, attach a shared store: ProtectEntity.create('${name}').configure({ store: 'main' }).attach() of @leyyo/protect-entity.`,
        },
      );
    }
    developerWarnings.warn(
      'leyyo.protect.memory.exception',
      `The key store ${name} keeps the keys of data protection in memory in ${environment}`,
      {
        name,
        environment,
        reason,
        hint: 'The reason is taken as given and cannot be checked. A memory key store loses its keys when the pod ends, so every payload protected with them can no longer be read, and every pod has keys of its own.',
      },
    );
    entry.isChecked = true;
  }
}

/** Data protection of the process: `dataProtection.forPurpose('velo.invite').protect(id)`. */
export const dataProtection: DataProtection = new DataProtectionImpl();

// The key ring reads `main`, made in memory when none is attached.
ringAccess.useSource(() => dataProtection.get());

// Found by the packages that have @leyyo/protect as an optional peer, without importing it.
(globalThis as Record<symbol, unknown>)[Symbol.for(DATA_PROTECTION_KEY)] = dataProtection;

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.data-protection', () => {
  dataProtection.$testReset();
});
