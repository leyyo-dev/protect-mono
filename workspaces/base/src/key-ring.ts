import { config, DeveloperError, logger, settings, testResets } from '@leyyo/core';
import { ProtectConfig } from './config/protect.config.ts';
import { protectCrypto } from './crypto.ts';
import type { ProtectionKeyInfo, ProtectionKeyStore, StoredProtectionKey } from './key-store.ts';
import { ProtectSettings } from './protect.settings.ts';

const log = logger.named('leyyo.protect.KeyRing');

/** The tries of a refresh to make a key when other pods make theirs at the same time. */
const CREATE_TRIES = 3;
/** A master key: 32 bytes in base64 or base64url. */
const BASE64 = /^[A-Za-z0-9+/_-]+={0,2}$/;
/** What `_tell` sees for a ring without keys. */
const EMPTY_SIGNATURE = '|undefined';

/** Options of `keyRing.create`. */
export interface CreateKeyOptions {
  /**
   * From when the key protects new payloads; `ProtectSettings.activationDelayMs` from now when
   * missing. `new Date()` makes it the default at once (other pods may not know it yet; a payload
   * they get with it fails until their next reload).
   */
  readonly activatesAt?: Date | string;
}

/** Called when the keys of the ring changed after a load: a new key, a revocation, a new default. */
export type KeyRingListener = (keys: readonly ProtectionKeyInfo[]) => void;

/**
 * The keys of data protection, loaded from the store: which one protects new payloads (the
 * default), which ones still unprotect old ones, and their rotation. Its host loads it at
 * bootstrap and refreshes it every `ProtectSettings.refreshMs`.
 */
export interface KeyRing {
  /** Whether the ring has been loaded from the store. */
  readonly isLoaded: boolean;
  /** Every key of the ring, oldest first; never the key material. */
  readonly keys: readonly ProtectionKeyInfo[];
  /** The key that protects new payloads now; `undefined` before the load or without any key. */
  readonly defaultKey: ProtectionKeyInfo | undefined;
  /**
   * Reads the keys from the store, unwrapping each with its master key; a key that cannot be
   * unwrapped is left out with an error log. When the store holds keys and none of them unwraps
   * (master keys of another environment, or the old one removed before `rewrap`), the load fails
   * and the ring keeps what it held, so no key is made for the wrong masters.
   * @throws {DeveloperError} `leyyo.protect.no-store`, `leyyo.protect.no-master-key`,
   * `leyyo.protect.invalid-master-key`, `leyyo.protect.invalid-settings`,
   * `leyyo.protect.master-key-mismatch`.
   */
  load(): Promise<void>;
  /**
   * Loads the ring and makes a key when one is needed: the first key of the ring (active at once),
   * a key when none can protect (active at once), or the next key when the default one expires
   * within `renewBeforeMs` (active after `activationDelayMs`). Pods that make a key at once agree
   * through the store: only one of them adds it, the others load it.
   * @throws {DeveloperError} like `load`.
   */
  refresh(): Promise<void>;
  /**
   * Makes a new key now, whatever the rotation says (a key suspected to be leaked is revoked
   * instead, which makes the next one at once).
   * @throws {DeveloperError} like `load`; `leyyo.protect.key-taken` when other pods kept adding
   * keys.
   */
  create(options?: CreateKeyOptions): Promise<ProtectionKeyInfo>;
  /**
   * Revokes a key: its payloads fail with `ProtectionKeyRevokedError` on every pod after its next
   * reload, at once on this one. When it was the default, a new key is made, active at once.
   * Keys are never deleted.
   * @throws {DeveloperError} like `load`; `leyyo.protect.unknown-key`.
   */
  revoke(id: number, reason?: string): Promise<void>;
  /**
   * Wraps every key again with the first master key (`PROTECT_MASTER_KEYS`), after a new master
   * key was put in front; returns the number of keys changed. Then the old master key can go.
   * @throws {DeveloperError} like `load`.
   */
  rewrap(): Promise<number>;
  /**
   * Calls `listener` when the keys changed after a load (a new key, a revocation, another
   * default), e.g. to tell the other pods through a broker so they `refresh` before their
   * interval. Returns a function that stops it.
   */
  onChange(listener: KeyRingListener): () => void;
  /** Forgets the keys, the store and the listeners. Only for tests. */
  $testReset(): void;
}

/** A key of the ring with its material. */
interface RingKey {
  readonly info: ProtectionKeyInfo;
  readonly material: Uint8Array;
  readonly activatesAt: number;
  readonly expiresAt: number;
  readonly isRevoked: boolean;
}

/** A master key with its id. */
interface MasterKey {
  readonly id: string;
  readonly key: Buffer;
}

/**
 * The key ring.
 * @internal
 */
class KeyRingImpl implements KeyRing {
  private _store: ProtectionKeyStore | undefined;
  private _keys = new Map<number, RingKey>();
  private _isLoaded = false;
  private _loading: Promise<void> | undefined;
  private _signature = EMPTY_SIGNATURE;
  private _listeners: KeyRingListener[] = [];
  private _missRefreshAt = 0;
  private _warnedExpired = new Set<number>();

  get isLoaded(): boolean {
    return this._isLoaded;
  }

  /** Whether a store has been set (`dataProtection.configure`). */
  get hasStore(): boolean {
    return this._store !== undefined;
  }

  get keys(): readonly ProtectionKeyInfo[] {
    return [...this._keys.values()].sort((a, b) => a.info.id - b.info.id).map((k) => k.info);
  }

  get defaultKey(): ProtectionKeyInfo | undefined {
    return this._default(Date.now())?.info;
  }

  /**
   * Sets the store.
   * @internal
   */
  useStore(store: ProtectionKeyStore): void {
    this._store = store;
  }

  async load(): Promise<void> {
    // One load at a time; a load asked for during another waits for it and starts again, so it
    // sees what the store holds after it was asked for.
    while (this._loading !== undefined) {
      await this._loading.catch(() => undefined);
    }
    this._loading = this._load();
    try {
      await this._loading;
    } finally {
      this._loading = undefined;
    }
  }

  async refresh(): Promise<void> {
    await this.load();
    for (let attempt = 0; attempt < CREATE_TRIES; attempt++) {
      const now = Date.now();
      const need = this._need(now);
      if (need === undefined) {
        return;
      }
      const activatesAt = need === 'now' ? now : now + this._settings().activationDelayMs;
      const created = await this._insert(activatesAt);
      await this.load();
      if (created !== undefined) {
        log.info('a protection key was made', {
          keyId: created.id,
          activatesAt: created.activatesAt,
          expiresAt: created.expiresAt,
        });
        return;
      }
    }
  }

  async create(options: CreateKeyOptions = {}): Promise<ProtectionKeyInfo> {
    await this.load();
    const now = Date.now();
    const activatesAt =
      options.activatesAt === undefined
        ? now + this._settings().activationDelayMs
        : new Date(options.activatesAt).getTime();
    for (let attempt = 0; attempt < CREATE_TRIES; attempt++) {
      const created = await this._insert(activatesAt);
      await this.load();
      if (created !== undefined) {
        return created;
      }
    }
    throw new DeveloperError(
      'leyyo.protect.key-taken',
      'A protection key could not be added: other pods kept adding keys with the same ids',
      {
        hint: 'A key takes the next id of the ring; the store refused it three times because another key had it.',
        fix: 'Try again; make keys from one place (the rotation of ProtectionHost) instead of many pods at once.',
      },
    );
  }

  async revoke(id: number, reason?: string): Promise<void> {
    await this.load();
    if (!this._keys.has(id)) {
      throw new DeveloperError(
        'leyyo.protect.unknown-key',
        `The key ring has no key ${String(id)}`,
        {
          keyId: id,
          hint: 'Only a key of the ring can be revoked; the ids are in keyRing.keys.',
          fix: 'Pick the id from keyRing.keys, e.g. keyRing.revoke(keyRing.defaultKey.id).',
        },
      );
    }
    await this._storeOf().update(id, {
      revokedAt: new Date().toISOString(),
      ...(reason === undefined ? {} : { revokeReason: reason }),
    });
    log.warn('a protection key was revoked', { keyId: id });
    await this.refresh();
  }

  async rewrap(): Promise<number> {
    await this.load();
    const [master] = this._masters();
    if (master === undefined) {
      return 0;
    }
    let count = 0;
    for (const key of this._keys.values()) {
      if (key.info.masterId !== master.id) {
        await this._storeOf().update(key.info.id, {
          masterId: master.id,
          wrapped: protectCrypto.wrap(master.key, key.material, this._binding(key.info)),
        });
        count++;
      }
    }
    await this.load();
    return count;
  }

  onChange(listener: KeyRingListener): () => void {
    this._listeners.push(listener);
    return () => {
      this._listeners = this._listeners.filter((l) => l !== listener);
    };
  }

  /**
   * The key to protect with now: the default key, else (no key active, e.g. the next key waits
   * for its activation) the latest key that was active, with a warning once.
   * @internal
   */
  current(): { readonly id: number; readonly material: Uint8Array } | undefined {
    const now = Date.now();
    const found = this._default(now);
    if (found !== undefined && found.expiresAt <= now && !this._warnedExpired.has(found.info.id)) {
      this._warnedExpired.add(found.info.id);
      log.warn('no protection key is active; the latest key protects after its expiry', {
        keyId: found.info.id,
        expiresAt: found.info.expiresAt,
      });
    }
    return found === undefined ? undefined : { id: found.info.id, material: found.material };
  }

  /**
   * A key by its id, to unprotect; `undefined` for a key the ring does not know, which starts a
   * reload in the background (at most once per `unknownKeyRefreshMs`).
   * @internal
   */
  find(id: number): { readonly material: Uint8Array; readonly isRevoked: boolean } | undefined {
    const found = this._keys.get(id);
    if (found === undefined && this._store !== undefined && this._isLoaded) {
      const now = Date.now();
      if (now - this._missRefreshAt >= this._settings().unknownKeyRefreshMs) {
        this._missRefreshAt = now;
        this.load().catch((e: unknown) => {
          log.warn('the key ring could not be reloaded for an unknown key', e);
        });
      }
    }
    return found;
  }

  $testReset(): void {
    this._store = undefined;
    this._keys = new Map();
    this._isLoaded = false;
    this._loading = undefined;
    this._signature = EMPTY_SIGNATURE;
    this._listeners = [];
    this._missRefreshAt = 0;
    this._warnedExpired = new Set();
  }

  private async _load(): Promise<void> {
    const store = this._storeOf();
    const limits = this._settings();
    const masters = this._masters();
    const stored = [...(await store.list())].sort((a, b) => b.id - a.id);
    if (stored.length > limits.maxKeys) {
      log.warn('the key ring holds only the newest keys; older ones are left out', {
        maxKeys: limits.maxKeys,
        leftOut: stored.length - limits.maxKeys,
      });
    }
    const held = stored.slice(0, limits.maxKeys);
    const keys = new Map<number, RingKey>();
    for (const s of held) {
      const key = this._unwrap(s, masters);
      if (key !== undefined) {
        keys.set(s.id, key);
      }
    }
    if (held.length > 0 && keys.size === 0) {
      // Going on would make a key under these masters at once: a fork of the ring whose payloads
      // the other pods, and this one once the configuration is corrected, cannot read.
      throw new DeveloperError(
        'leyyo.protect.master-key-mismatch',
        'No key of the store can be unwrapped with the configured master keys',
        {
          keys: held.length,
          masterIds: [...new Set(held.map((s) => s.masterId))],
          configuredIds: masters.map((m) => m.id),
          hint: 'The store holds keys, but PROTECT_MASTER_KEYS has none of the masters that wrapped them (another environment, or the old master removed before keyRing.rewrap()), or the keys were changed in the store.',
          fix: 'Set PROTECT_MASTER_KEYS to the master keys of this environment; when rotating, keep the old master at the end until keyRing.rewrap() has run.',
        },
      );
    }
    this._keys = keys;
    this._isLoaded = true;
    this._tell();
  }

  private _unwrap(stored: StoredProtectionKey, masters: readonly MasterKey[]): RingKey | undefined {
    const master = masters.find((m) => m.id === stored.masterId);
    if (master === undefined) {
      log.error('a protection key is wrapped by a master key that is not configured', {
        keyId: stored.id,
        masterId: stored.masterId,
        hint: 'A master key is removed from PROTECT_MASTER_KEYS only after keyRing.rewrap() wrapped every key with the new one.',
        fix: 'Put the old master key back at the end of PROTECT_MASTER_KEYS and call keyRing.rewrap().',
      });
      return undefined;
    }
    const info: ProtectionKeyInfo = {
      id: stored.id,
      createdAt: stored.createdAt,
      activatesAt: stored.activatesAt,
      expiresAt: stored.expiresAt,
      masterId: stored.masterId,
      ...(stored.revokedAt === undefined ? {} : { revokedAt: stored.revokedAt }),
      ...(stored.revokeReason === undefined ? {} : { revokeReason: stored.revokeReason }),
    };
    const material = protectCrypto.unwrap(master.key, stored.wrapped, this._binding(info));
    if (material === undefined) {
      log.error('a protection key cannot be unwrapped; it was changed in the store', {
        keyId: stored.id,
      });
      return undefined;
    }
    return {
      info,
      material,
      activatesAt: new Date(info.activatesAt).getTime(),
      expiresAt: new Date(info.expiresAt).getTime(),
      isRevoked: info.revokedAt !== undefined,
    };
  }

  /** Tells the listeners when the keys or the default changed since the last load. */
  private _tell(): void {
    const keys = this.keys;
    const signature = `${keys.map((k) => `${String(k.id)}${k.revokedAt === undefined ? '' : 'r'}`).join(',')}|${String(this.defaultKey?.id)}`;
    if (signature === this._signature) {
      return;
    }
    this._signature = signature;
    for (const listener of this._listeners) {
      try {
        listener(keys);
      } catch (e) {
        log.warn('a listener of the key ring failed', e);
      }
    }
  }

  /**
   * The default key at `now`: of the keys that are not revoked and are active (activated, not
   * expired), the one activated last, then the highest id, so every pod with the same keys picks
   * the same one. Without an active key, the one activated last (expired).
   */
  private _default(now: number): RingKey | undefined {
    const candidates = [...this._keys.values()].filter((k) => !k.isRevoked && k.activatesAt <= now);
    const pick = (keys: RingKey[]): RingKey | undefined =>
      keys.sort((a, b) => b.activatesAt - a.activatesAt || b.info.id - a.info.id)[0];
    return pick(candidates.filter((k) => k.expiresAt > now)) ?? pick(candidates);
  }

  /** Whether a key is needed: `now` (active at once), `later` (after the delay) or none. */
  private _need(now: number): 'now' | 'later' | undefined {
    const live = [...this._keys.values()].filter((k) => !k.isRevoked);
    const active = live.filter((k) => k.activatesAt <= now && k.expiresAt > now);
    const pending = live.filter((k) => k.activatesAt > now);
    if (active.length === 0) {
      return pending.length === 0 ? 'now' : undefined;
    }
    const latest = Math.max(...live.map((k) => k.expiresAt));
    return latest - now <= this._settings().renewBeforeMs ? 'later' : undefined;
  }

  /** Adds a key with the next id; `undefined` when another pod took the id. */
  private async _insert(activatesAt: number): Promise<ProtectionKeyInfo | undefined> {
    const [master] = this._masters();
    if (master === undefined) {
      return undefined;
    }
    const store = this._storeOf();
    const stored = await store.list();
    const id = Math.max(0, ...stored.map((s) => s.id)) + 1;
    const info: ProtectionKeyInfo = {
      id,
      createdAt: new Date().toISOString(),
      activatesAt: new Date(activatesAt).toISOString(),
      expiresAt: new Date(activatesAt + this._settings().keyLifetimeMs).toISOString(),
      masterId: master.id,
    };
    const wrapped = protectCrypto.wrap(master.key, protectCrypto.newKey(), this._binding(info));
    return (await store.insert({ ...info, wrapped })) ? info : undefined;
  }

  /** What a wrapped key is bound to: its id and its times. */
  private _binding(info: ProtectionKeyInfo): string {
    return `leyyo.protect.key.v1|${String(info.id)}|${info.createdAt}|${info.activatesAt}|${info.expiresAt}`;
  }

  private _storeOf(): ProtectionKeyStore {
    if (this._store === undefined) {
      throw new DeveloperError('leyyo.protect.no-store', 'Data protection has no key store', {
        hint: 'The keys of the ring are shared by every pod through a store; without one there is nothing to load or keep keys in.',
        fix: 'Set it where the application sets up its stores: dataProtection.configure({ store: new EntityKeyStore() }) (@leyyo/protect-entity), or MemoryKeyStore of @leyyo/protect/testing in tests.',
      });
    }
    return this._store;
  }

  /** The master keys of the config, checked; the first one wraps. */
  private _masters(): MasterKey[] {
    const texts = config.get(ProtectConfig).masterKeys;
    if (texts.length === 0) {
      throw new DeveloperError('leyyo.protect.no-master-key', 'PROTECT_MASTER_KEYS is empty', {
        env: 'PROTECT_MASTER_KEYS',
        hint: 'The data keys are stored wrapped by a master key, so the store alone reads nothing; at least one master key is needed.',
        fix: 'Set PROTECT_MASTER_KEYS to the output of `openssl rand -base64 32`, from the secret store of the deployment.',
      });
    }
    return texts.map((text, index) => {
      const key = Buffer.from(text.trim(), 'base64');
      if (!BASE64.test(text.trim()) || key.length !== 32) {
        throw new DeveloperError(
          'leyyo.protect.invalid-master-key',
          `The master key ${String(index + 1)} of PROTECT_MASTER_KEYS is not 32 bytes in base64`,
          {
            env: 'PROTECT_MASTER_KEYS',
            index,
            hint: 'A master key is an AES-256 key: 32 random bytes, written in base64; master keys are separated by ;.',
            fix: 'Make one with `openssl rand -base64 32`; list several newest first: PROTECT_MASTER_KEYS=<new>;<old>.',
          },
        );
      }
      return { id: protectCrypto.masterIdOf(key), key };
    });
  }

  /**
   * The settings, checked together.
   * @throws {DeveloperError} `leyyo.protect.invalid-settings`.
   */
  private _settings(): ProtectSettings {
    const s = settings.get(ProtectSettings);
    const problems: string[] = [];
    const positive: (keyof ProtectSettings)[] = [
      'keyLifetimeMs',
      'renewBeforeMs',
      'activationDelayMs',
      'refreshMs',
      'unknownKeyRefreshMs',
      'maxKeys',
    ];
    for (const name of positive) {
      if (!Number.isSafeInteger(s[name]) || s[name] <= 0) {
        problems.push(`${name} is a positive integer`);
      }
    }
    if (s.renewBeforeMs >= s.keyLifetimeMs) {
      problems.push('renewBeforeMs is less than keyLifetimeMs');
    }
    if (s.activationDelayMs > s.renewBeforeMs) {
      problems.push('activationDelayMs is at most renewBeforeMs');
    }
    if (s.refreshMs >= s.activationDelayMs) {
      problems.push('refreshMs is less than activationDelayMs');
    }
    if (problems.length > 0) {
      throw new DeveloperError(
        'leyyo.protect.invalid-settings',
        `ProtectSettings do not fit together: ${problems.join('; ')}`,
        {
          problems,
          hint: 'A new key must be known by every pod (refreshMs) before it becomes the default (activationDelayMs), and be made (renewBeforeMs) early enough to be active before the default key expires (keyLifetimeMs).',
          fix: 'Keep refreshMs < activationDelayMs <= renewBeforeMs < keyLifetimeMs, e.g. the defaults: 1 hour, 2 days, 2 days, 90 days.',
        },
      );
    }
    return s;
  }
}

const keyRingImpl = new KeyRingImpl();

/** The key ring of data protection: `keyRing.revoke(id)`, `keyRing.rewrap()`. */
export const keyRing: KeyRing = keyRingImpl;

/**
 * What the other files of the package use of the key ring, besides its interface.
 * @internal
 */
export const ringAccess = {
  /**
   * The key to protect and sign with now, with its material: the default key, else the latest key
   * that was active (warned once); `undefined` while the ring holds no key. Used by `Protector`.
   */
  current: () => keyRingImpl.current(),
  /**
   * The key of a payload or a signature by its id, with its material and whether it is revoked;
   * `undefined` for a key the ring does not know, which starts a reload in the background (at most
   * once per `unknownKeyRefreshMs`). Used by `Protector` to unprotect and verify.
   */
  find: (id: number) => keyRingImpl.find(id),
  /**
   * Sets the store the ring loads its keys from and writes new keys to; called by
   * `dataProtection.configure`.
   */
  useStore: (store: ProtectionKeyStore) => {
    keyRingImpl.useStore(store);
  },
  /** Whether a store has been set (`dataProtection.configure`); read by `dataProtection`. */
  hasStore: () => keyRingImpl.hasStore,
};

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.key-ring', () => {
  keyRingImpl.$testReset();
});
