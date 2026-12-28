import { config, DeveloperError, hub, logger, settings, testResets, timeLimits } from '@leyyo/core';
import { ProtectConfig } from './config/protect.config.ts';
import { protectCrypto } from './crypto.ts';
import { envMasterKeyProvider } from './env-master-key-provider.ts';
import { MasterKeyUnavailableError } from './errors/master-key-unavailable.error.ts';
import type { ProtectionKeyInfo, ProtectionKeyStore, StoredProtectionKey } from './key-store.ts';
import type { MasterKeyProvider, WrappedDataKey } from './master-key-provider.ts';
import { masterKeys } from './master-keys.ts';
import { ProtectSettings } from './protect.settings.ts';
import { FQN } from './leyyo/namespace.ts';

/** How often the error of a key expired past its grace is logged. */
const EXPIRED_LOG_MS = 3_600_000;
/**
 * How long a master key provider may take for one call (30 seconds). The client of a cloud SDK sets
 * no limit of its own.
 */
const PROVIDER_TIMEOUT_MS = 30_000;

const log = logger.named(FQN.of('KeyRing'));

/** The tries of a refresh to make a key when other pods make theirs at the same time. */
const CREATE_TRIES = 3;
/** Bytes of a data key. */
const KEY_BYTES = 32;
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

/** What a pod publishes when its keys changed, so every pod loads the ring again. */
export interface KeysChanged {
  /** Only for the logs; the keys themselves never travel. */
  readonly reason: 'keys-changed';
}

/** How a change of the keys reaches every pod at once (`keyRing.broadcast`). */
export interface KeyRingBroadcast {
  /**
   * The topic every pod hears through the hub of `@leyyo/core` (area `protect`, broadcast); the
   * application gives the hub its topic source (`hub.useTopics(brokerHubTopics(broker))`).
   */
  readonly topic: string;
  /** Publishes on the topic: `(topic, data) => brokers.get().publish(topic, { data })`. */
  readonly publish: (topic: string, data: KeysChanged) => Promise<void>;
}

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
   * The ids of the keys whose revocation was lifted in the store (`revokedAt` removed, or the
   * record put back as it was before the revocation), as the last load found them. They stay
   * revoked: their payloads fail with `ProtectionKeyTamperedError`. `keyRing.revoke(id)` writes
   * the revocation again.
   */
  readonly tampered: readonly number[];
  /**
   * Reads the keys from the store, unwrapping each with its master key; a key that cannot be
   * unwrapped is left out with an error log. When the store holds keys and none of them unwraps
   * (master keys of another environment, or the old one removed before `rewrap`), the load fails
   * and the ring keeps what it held, so no key is made for the wrong masters.
   * @throws {DeveloperError} `leyyo.protect.memory-refused` (no store attached outside
   * `development` and `test`), `leyyo.protect.no-master-key`,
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
   * Keys are never deleted. The wrapped key is sealed as revoked by the master key, so removing
   * `revokedAt` in the store lifts nothing; against the record put back as it was before, list
   * the id in `PROTECT_REVOKED_KEYS` (`ProtectConfig.revokedKeys`).
   * @throws {DeveloperError} like `load`; `leyyo.protect.unknown-key`.
   */
  revoke(id: number, reason?: string): Promise<void>;
  /**
   * Wraps every key again with the first master key (`PROTECT_MASTER_KEYS`), after a new master
   * key was put in front; returns the number of keys changed. Then the old master key can go. A
   * revoked key that is not sealed as revoked yet (revoked by an older version) is sealed too.
   * @throws {DeveloperError} like `load`.
   */
  rewrap(): Promise<number>;
  /**
   * Calls `listener` when the keys changed after a load (a new key, a revocation, another
   * default), e.g. to tell the other pods through a broker so they `refresh` before their
   * interval. Returns a function that stops it.
   */
  onChange(listener: KeyRingListener): () => void;
  /**
   * Tells every pod of a change of the keys through a broker (once, at startup, before
   * `lifecycle.start()`): a pod whose keys changed after its first load (a key it made or revoked,
   * a new default) publishes on the topic, and every pod that hears it loads the ring again, so a
   * revocation holds everywhere at once instead of within `ProtectSettings.refreshMs`. A pod that
   * changed because it heard does not publish again, and a publish that fails is logged: the
   * other pods then learn of the change at their next refresh, as without the broadcast.
   * @throws {DeveloperError} `leyyo.protect.broadcast-set` when called twice.
   */
  broadcast(options: KeyRingBroadcast): void;
  /** Forgets the keys, the listeners and the broadcast. Only for tests. */
  $testReset(): void;
}

/** A key of the ring with its material. */
interface RingKey {
  readonly info: ProtectionKeyInfo;
  readonly material: Uint8Array;
  readonly activatesAt: number;
  readonly expiresAt: number;
  readonly isRevoked: boolean;
  /** Whether its wrapping says it is revoked (`_binding`), so `revokedAt` cannot just be removed. */
  readonly isSealed: boolean;
  /** Whether its revocation was lifted in the store; it stays revoked. */
  readonly isTampered: boolean;
  /**
   * Until when the ring uses the key without unwrapping it again, in milliseconds since the epoch:
   * `ProtectSettings.unwrapCacheMs` after a remote provider unwrapped it, without end for a local
   * one.
   */
  readonly heldUntil: number;
}

/** A data key that a remote provider unwrapped, kept in memory only. */
interface UnwrappedKey {
  readonly masterId: string;
  readonly wrapped: string;
  /** The binding of the live key; the times of the record it was unwrapped for. */
  readonly binding: string;
  readonly material: Buffer;
  readonly isSealed: boolean;
  /** When the provider unwrapped (or wrapped) it. */
  readonly at: number;
}

/**
 * The key ring.
 * @internal
 */
class KeyRingImpl implements KeyRing {
  /** Answers the store of the ring, the `main` of `dataProtection`; set once by it. */
  private _source: (() => ProtectionKeyStore) | undefined;
  private _keys = new Map<number, RingKey>();
  private _isLoaded = false;
  /** Counts the resets, so a load that began before one leaves the ring empty. */
  private _era = 0;
  private _loading: Promise<void> | undefined;
  private _signature = EMPTY_SIGNATURE;
  private _listeners: KeyRingListener[] = [];
  private _broadcast: KeyRingBroadcast | undefined;
  /** Stops hearing the broadcast topic; set while it is heard. */
  private _unneed: (() => void) | undefined;
  /** The loads running because another pod told of a change; what they find is not published. */
  private _hearing = 0;
  private _missRefreshAt = 0;
  private _warnedExpired = new Set<number>();
  /** When the error of a key expired past its grace was logged last. */
  private _expiredLoggedAt = Number.NEGATIVE_INFINITY;
  /** The held keys of the store this pod could not unwrap at the last load (protect-58). */
  private _unreadable: readonly StoredProtectionKey[] = [];
  /**
   * The keys this pod has seen revoked since it started: a store that shows one of them as not
   * revoked later was rolled back (protect-3).
   */
  private _seenRevoked = new Set<number>();
  /**
   * The data keys a remote provider unwrapped, by key id: a load asks the provider again only for
   * a record that changed or an answer older than half of `unwrapCacheMs`. In memory only.
   */
  private _unwrapped = new Map<number, UnwrappedKey>();
  /** When the error of a key held past `unwrapCacheMs` was logged last. */
  private _staleLoggedAt = Number.NEGATIVE_INFINITY;

  get isLoaded(): boolean {
    return this._isLoaded;
  }

  get keys(): readonly ProtectionKeyInfo[] {
    return [...this._keys.values()].sort((a, b) => a.info.id - b.info.id).map((k) => k.info);
  }

  get defaultKey(): ProtectionKeyInfo | undefined {
    return this._default(Date.now())?.info;
  }

  /**
   * Sets where the ring finds its store: `dataProtection.get()`, which makes a memory `main` when
   * none is attached (or refuses it outside `development` and `test`).
   * @internal
   */
  useSource(source: () => ProtectionKeyStore): void {
    this._source = source;
  }

  get tampered(): readonly number[] {
    return [...this._keys.values()]
      .filter((k) => k.isTampered)
      .map((k) => k.info.id)
      .sort((a, b) => a - b);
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
      if (need === undefined || this._isBlocked(now)) {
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
    const key = this._keys.get(id);
    if (key === undefined) {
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
    // One write: the date for people, and the wrapping that says "revoked" for the ring. A store
    // writer can remove the date, but cannot wrap the key as a live one again. The key keeps its
    // provider (the one that unwrapped it); only `rewrap` moves a key to another.
    const sealed = await this._seal(key);
    await this._storeOf().update(id, {
      revokedAt: new Date().toISOString(),
      ...(reason === undefined ? {} : { revokeReason: reason }),
      ...(sealed ?? {}),
    });
    log.warn('a protection key was revoked', { keyId: id });
    await this.refresh();
  }

  async rewrap(): Promise<number> {
    await this.load();
    const provider = masterKeys.wrapping;
    let count = 0;
    for (const key of [...this._keys.values()]) {
      // The provider says which of its keys (and which version) wraps now; a key that is already
      // under it is left as it is.
      const again = await this._within(
        provider,
        'wrap',
        provider.wrap(key.material, this._binding(key.info, key.isRevoked)),
      );
      if (again.masterId !== key.info.masterId || (key.isRevoked && !key.isSealed)) {
        await this._storeOf().update(key.info.id, again);
        this._remember(provider, key.info, again, key.material, key.isRevoked);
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

  broadcast(options: KeyRingBroadcast): void {
    if (this._broadcast !== undefined) {
      throw new DeveloperError(
        'leyyo.protect.broadcast-set',
        'The broadcast of the key ring is set twice',
        {
          topic: options.topic,
          hint: 'One topic tells every pod of a change of the keys; a second one would publish every change twice.',
          fix: 'Call keyRing.broadcast(...) once, at startup.',
        },
      );
    }
    this._broadcast = options;
    this._unneed = hub.need('protect', options.topic, async () => {
      this._hearing++;
      try {
        await this.load();
      } finally {
        this._hearing--;
      }
    });
  }

  /**
   * The key to protect with now: the default key, else (no key active, e.g. the next key waits
   * for its activation) the latest key that was active, with a warning once. Past its expiry by
   * more than `renewBeforeMs` (the refreshes kept failing) no key protects: `undefined`, logged as
   * an error at most once an hour, so new payloads never go under a key past its lifetime for good.
   * @internal
   */
  current(): { readonly id: number; readonly material: Uint8Array } | undefined {
    const now = Date.now();
    const found = this._default(now);
    if (found === undefined) {
      this._stale(now);
    }
    if (found !== undefined && now - found.expiresAt > this._settings().renewBeforeMs) {
      if (now - this._expiredLoggedAt >= EXPIRED_LOG_MS) {
        this._expiredLoggedAt = now;
        log.error('no protection key protects: the latest key expired past its grace', {
          keyId: found.info.id,
          expiresAt: found.info.expiresAt,
          graceMs: this._settings().renewBeforeMs,
          hint: 'No new key could be made since the latest one expired (the key store is down, or refuses writes); payloads under the old key still open.',
          fix: 'Bring the key store back, or make a key: await keyRing.create().',
        });
      }
      return undefined;
    }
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
  find(
    id: number,
  ):
    | { readonly material: Uint8Array; readonly isRevoked: boolean; readonly isTampered: boolean }
    | undefined {
    const now = Date.now();
    const held = this._keys.get(id);
    // A key a remote provider has not confirmed within `unwrapCacheMs` is not used any more; the
    // reload below asks the provider again.
    const found = held !== undefined && held.heldUntil > now ? held : undefined;
    if (held !== undefined && found === undefined) {
      this._stale(now);
    }
    if (found === undefined && this._isLoaded) {
      if (now - this._missRefreshAt >= this._settings().unknownKeyRefreshMs) {
        this._missRefreshAt = now;
        this.load().catch((e: unknown) => {
          log.warn('the key ring could not be reloaded for an unknown key', e);
        });
      }
    }
    return found;
  }

  /**
   * Every key that is not revoked, with its material, newest first: the keys a blind index of a
   * stored value may have been made with (`Protector.blindAll`).
   * @internal
   */
  readable(): { readonly id: number; readonly material: Uint8Array }[] {
    const now = Date.now();
    return [...this._keys.values()]
      .filter((k) => !k.isRevoked && k.heldUntil > now)
      .sort((a, b) => b.info.id - a.info.id)
      .map((k) => ({ id: k.info.id, material: k.material }));
  }

  $testReset(): void {
    this._era++;
    this._keys = new Map();
    this._isLoaded = false;
    this._loading = undefined;
    this._signature = EMPTY_SIGNATURE;
    this._listeners = [];
    this._unneed?.();
    this._unneed = undefined;
    this._broadcast = undefined;
    this._hearing = 0;
    this._missRefreshAt = 0;
    this._warnedExpired = new Set();
    this._expiredLoggedAt = Number.NEGATIVE_INFINITY;
    this._unreadable = [];
    this._seenRevoked = new Set();
    this._unwrapped = new Map();
    this._staleLoggedAt = Number.NEGATIVE_INFINITY;
  }

  private async _load(): Promise<void> {
    const era = this._era;
    const store = this._storeOf();
    const limits = this._settings();
    // The master keys of the configuration are checked at every load; one is needed only while
    // no other provider wraps.
    envMasterKeyProvider.check(masterKeys.wrapping === envMasterKeyProvider);
    const now = Date.now();
    const stored = [...(await store.list())].sort((a, b) => b.id - a.id);
    if (stored.length > limits.maxKeys) {
      log.warn('the key ring holds only the newest keys; older ones are left out', {
        maxKeys: limits.maxKeys,
        leftOut: stored.length - limits.maxKeys,
      });
    }
    const held = stored.slice(0, limits.maxKeys);
    const keys = new Map<number, RingKey>();
    const unreadable: StoredProtectionKey[] = [];
    const anchored = new Set(config.get(ProtectConfig).revokedKeys);
    for (const s of held) {
      const key = await this._unwrap(s, anchored, now, limits.unwrapCacheMs);
      if (key === undefined) {
        unreadable.push(s);
      } else {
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
          configuredIds: envMasterKeyProvider.ids,
          providers: masterKeys.providers.map((p) => p.name),
          hint: 'The store holds keys, but neither PROTECT_MASTER_KEYS nor a master key provider has the masters that wrapped them (another environment, or the old master removed before keyRing.rewrap()), or the keys were changed in the store.',
          fix: 'Set PROTECT_MASTER_KEYS (or the keys of the provider) to the master keys of this environment; when rotating, keep the old master at the end until keyRing.rewrap() has run.',
        },
      );
    }
    if (era !== this._era) {
      // Forgotten meanwhile: a load of before the reset brings nothing back.
      return;
    }
    this._keys = keys;
    for (const id of [...this._unwrapped.keys()]) {
      if (!keys.has(id)) {
        this._unwrapped.delete(id);
      }
    }
    // A key known as revoked blocks nothing when its record no longer unwraps.
    this._unreadable = unreadable.filter(
      (s) => !anchored.has(s.id) && !this._seenRevoked.has(s.id),
    );
    for (const key of keys.values()) {
      if (key.isRevoked) {
        this._seenRevoked.add(key.info.id);
      }
    }
    // What a pod finds at its first load is what the others hold already: nothing to publish.
    const isFirst = !this._isLoaded;
    this._isLoaded = true;
    this._tell(!isFirst && this._hearing === 0);
  }

  private async _unwrap(
    stored: StoredProtectionKey,
    anchored: ReadonlySet<number>,
    now: number,
    cacheMs: number,
  ): Promise<RingKey | undefined> {
    const provider = masterKeys.find(stored.masterId);
    if (provider === undefined) {
      log.error('a protection key is wrapped by a master key that is not configured', {
        keyId: stored.id,
        masterId: stored.masterId,
        hint: 'A master key is removed from PROTECT_MASTER_KEYS, or from its provider, only after keyRing.rewrap() wrapped every key with the new one.',
        fix: 'Put the old master key back (at the end of PROTECT_MASTER_KEYS, or among the old keys of its provider) and call keyRing.rewrap().',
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
    const opened = await this._open(provider, stored, info, now, cacheMs);
    if (opened === undefined) {
      log.error('a protection key cannot be unwrapped; it was changed in the store', {
        keyId: stored.id,
      });
      return undefined;
    }
    const { material, isSealed } = opened;
    const lifted = this._lifted(stored, isSealed, anchored);
    if (lifted !== undefined) {
      log.error('the revocation of a protection key was lifted in the store; it stays revoked', {
        keyId: stored.id,
        how: lifted,
        hint: 'Someone who may write the key store changed the record of a revoked key; only keyRing.revoke writes a revocation, and nothing lifts one.',
        fix: 'Find who writes the key store, then write the revocation again: await keyRing.revoke(id); keep the id in PROTECT_REVOKED_KEYS.',
      });
    }
    return {
      info,
      material,
      activatesAt: new Date(info.activatesAt).getTime(),
      expiresAt: new Date(info.expiresAt).getTime(),
      isRevoked: isSealed || info.revokedAt !== undefined || lifted !== undefined,
      isSealed,
      isTampered: lifted !== undefined,
      heldUntil: provider.isRemote ? opened.at + cacheMs : Number.POSITIVE_INFINITY,
    };
  }

  /**
   * The data key of a stored key, from its provider. A live key is wrapped with the plain
   * binding, a revoked one with the revoked binding: the wrapping, which only the master key
   * makes, says which it is, whatever `revokedAt` says. The binding the record claims is tried
   * first, so a remote provider is asked once for a key that was not tampered with; what it
   * answered is kept for half of `unwrapCacheMs`, for the same record only.
   * @throws {MasterKeyUnavailableError} from the provider; nothing is guessed then.
   */
  private async _open(
    provider: MasterKeyProvider,
    stored: StoredProtectionKey,
    info: ProtectionKeyInfo,
    now: number,
    cacheMs: number,
  ): Promise<UnwrappedKey | undefined> {
    const binding = this._binding(info, false);
    const kept = provider.isRemote ? this._unwrapped.get(stored.id) : undefined;
    if (
      kept?.masterId === stored.masterId &&
      kept.wrapped === stored.wrapped &&
      kept.binding === binding &&
      now - kept.at < cacheMs / 2
    ) {
      return kept;
    }
    const wrapped = { masterId: stored.masterId, wrapped: stored.wrapped };
    for (const isSealed of stored.revokedAt === undefined ? [false, true] : [true, false]) {
      const material = await this._within(
        provider,
        'unwrap',
        provider.unwrap(wrapped, this._binding(info, isSealed)),
      );
      if (material?.length === KEY_BYTES) {
        return this._remember(provider, info, wrapped, material, isSealed);
      }
    }
    this._unwrapped.delete(stored.id);
    return undefined;
  }

  /**
   * The answer of a provider, for at most `PROVIDER_TIMEOUT_MS`: the loads of the ring wait for
   * each other, so one call that never ends would hold the start and every later refresh.
   * @throws {MasterKeyUnavailableError} `reason: 'timeout'` when it took longer.
   */
  private async _within<T>(
    provider: MasterKeyProvider,
    operation: 'wrap' | 'unwrap',
    asking: Promise<T>,
  ): Promise<T> {
    if (await timeLimits.outlasts(asking, PROVIDER_TIMEOUT_MS)) {
      throw new MasterKeyUnavailableError({
        provider: provider.name,
        operation,
        reason: 'timeout',
        timeoutMs: PROVIDER_TIMEOUT_MS,
      });
    }
    return asking;
  }

  /** Keeps what a remote provider wrapped or unwrapped, so the next load does not ask again. */
  private _remember(
    provider: MasterKeyProvider,
    info: ProtectionKeyInfo,
    wrapped: WrappedDataKey,
    material: Uint8Array,
    isSealed: boolean,
  ): UnwrappedKey {
    const entry: UnwrappedKey = {
      masterId: wrapped.masterId,
      wrapped: wrapped.wrapped,
      binding: this._binding(info, false),
      material: Buffer.from(material),
      isSealed,
      at: Date.now(),
    };
    if (provider.isRemote) {
      this._unwrapped.set(info.id, entry);
    }
    return entry;
  }

  /**
   * The wrapping that says "revoked" for a key, by the provider that wrapped it; `undefined` when
   * its provider is gone or cannot be used now. The revocation is written all the same
   * (`revokedAt` alone revokes) and `rewrap` seals it later: a leaked key is never left live
   * because a service is down.
   */
  private async _seal(key: RingKey): Promise<WrappedDataKey | undefined> {
    const provider = masterKeys.find(key.info.masterId);
    if (provider === undefined) {
      return undefined;
    }
    try {
      const sealed = await this._within(
        provider,
        'wrap',
        provider.wrap(key.material, this._binding(key.info, true), key.info.masterId),
      );
      this._remember(provider, key.info, sealed, key.material, true);
      return sealed;
    } catch (e) {
      if (!(e instanceof MasterKeyUnavailableError)) {
        throw e;
      }
      log.error('a protection key is revoked, but its revocation is not sealed in its wrapping', {
        keyId: key.info.id,
        provider: provider.name,
        hint: 'The master key provider could not wrap now; the key is revoked by its revokedAt alone, which a writer of the key store can remove.',
        fix: 'Call keyRing.rewrap() when the provider answers again, and list the id in PROTECT_REVOKED_KEYS.',
      });
      return undefined;
    }
  }

  /**
   * Logs, at most once an hour, that keys are not used because their provider has not unwrapped
   * them again within `unwrapCacheMs`.
   */
  private _stale(now: number): void {
    const stale = [...this._keys.values()].filter((k) => k.heldUntil <= now);
    if (stale.length === 0 || now - this._staleLoggedAt < EXPIRED_LOG_MS) {
      return;
    }
    this._staleLoggedAt = now;
    log.error(
      'protection keys are not used: their master key provider did not unwrap them again in time',
      {
        keyIds: stale.map((k) => k.info.id).sort((a, b) => a - b),
        masterIds: [...new Set(stale.map((k) => k.info.masterId))],
        hint: 'An unwrapped data key is held in memory for at most ProtectSettings.unwrapCacheMs; the loads since then failed (MasterKeyUnavailableError), so the access to the master key may have been withdrawn.',
        fix: 'Bring the key management service back, or give this pod access to its key again; the next load unwraps the keys.',
      },
    );
  }

  /**
   * How the revocation of a key was lifted in the store, `undefined` when it was not:
   * `revoked-at-removed` (the wrapping says revoked, the record does not), or `record-put-back`
   * (the whole record says live, but `PROTECT_REVOKED_KEYS` or this pod's own memory knows the key
   * as revoked).
   */
  private _lifted(
    stored: StoredProtectionKey,
    isSealed: boolean,
    anchored: ReadonlySet<number>,
  ): 'revoked-at-removed' | 'record-put-back' | undefined {
    if (stored.revokedAt !== undefined) {
      return undefined;
    }
    if (isSealed) {
      return 'revoked-at-removed';
    }
    return anchored.has(stored.id) || this._seenRevoked.has(stored.id)
      ? 'record-put-back'
      : undefined;
  }

  /**
   * Tells the listeners when the keys or the default changed since the last load, and with
   * `shouldPublish` the other pods (`broadcast`).
   */
  private _tell(shouldPublish: boolean): void {
    const keys = this.keys;
    const signature = `${keys.map((k) => `${String(k.id)}${this._keys.get(k.id)?.isRevoked === true ? 'r' : ''}`).join(',')}|${String(this.defaultKey?.id)}`;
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
    const broadcast = this._broadcast;
    if (shouldPublish && broadcast !== undefined) {
      broadcast.publish(broadcast.topic, { reason: 'keys-changed' }).catch((e: unknown) => {
        log.warn('the change of the key ring could not be published', e, {
          topic: broadcast.topic,
        });
      });
    }
  }

  /**
   * The default key at `now`: of the keys that are not revoked and are active (activated, not
   * expired), the one activated last, then the highest id, so every pod with the same keys picks
   * the same one. Without an active key, the one activated last (expired).
   */
  private _default(now: number): RingKey | undefined {
    const candidates = [...this._keys.values()].filter(
      (k) => !k.isRevoked && k.activatesAt <= now && k.heldUntil > now,
    );
    const pick = (keys: RingKey[]): RingKey | undefined =>
      keys.sort((a, b) => b.activatesAt - a.activatesAt || b.info.id - a.info.id)[0];
    return pick(candidates.filter((k) => k.expiresAt > now)) ?? pick(candidates);
  }

  /**
   * Whether a key of the store that is not revoked and not expired could not be unwrapped here (a
   * stale master list during a rotation, a key changed in the store): the ring would see no key
   * where the other pods see one and make another, whose id skips the unread key, so its payloads
   * fail as unknown on this pod and the rotation forks. No key is made then; logged as an error
   * at every refresh until the configuration is corrected.
   */
  private _isBlocked(now: number): boolean {
    const live = this._unreadable.filter(
      (s) => s.revokedAt === undefined && Date.parse(s.expiresAt) > now,
    );
    if (live.length === 0) {
      return false;
    }
    log.error('no protection key is made while a live key of the store cannot be unwrapped', {
      keyIds: live.map((s) => s.id),
      masterIds: [...new Set(live.map((s) => s.masterId))],
      hint: 'Another pod made or rewrapped these keys under a master key this pod does not have, or the keys were changed in the store; a key made here would fork the ring.',
      fix: 'Give this pod the same PROTECT_MASTER_KEYS, or the same master key provider, as the others (the new master first, the old one after it until keyRing.rewrap() has run).',
    });
    return true;
  }

  /** Whether a key is needed: `now` (active at once), `later` (after the delay) or none. */
  private _need(now: number): 'now' | 'later' | undefined {
    const live = [...this._keys.values()].filter((k) => !k.isRevoked);
    const active = live.filter((k) => k.activatesAt <= now && k.expiresAt > now);
    const pending = live.filter((k) => k.activatesAt > now);
    if (active.length === 0) {
      // The next key may wait for its activation while an expired one still protects in its grace.
      // Without one (the default was revoked meanwhile) nothing protects until then.
      const { renewBeforeMs } = this._settings();
      const isCovered = live.some(
        (k) => k.activatesAt <= now && now - k.expiresAt <= renewBeforeMs,
      );
      return pending.length > 0 && isCovered ? undefined : 'now';
    }
    const latest = Math.max(...live.map((k) => k.expiresAt));
    return latest - now <= this._settings().renewBeforeMs ? 'later' : undefined;
  }

  /** Adds a key with the next id; `undefined` when another pod took the id. */
  private async _insert(activatesAt: number): Promise<ProtectionKeyInfo | undefined> {
    const provider = masterKeys.wrapping;
    const store = this._storeOf();
    const stored = await store.list();
    const id = Math.max(0, ...stored.map((s) => s.id)) + 1;
    const times = {
      id,
      createdAt: new Date().toISOString(),
      activatesAt: new Date(activatesAt).toISOString(),
      expiresAt: new Date(activatesAt + this._settings().keyLifetimeMs).toISOString(),
    };
    const material = protectCrypto.newKey();
    // The binding has no master id: the provider says which key wrapped only when it answers.
    const wrapped = await this._within(
      provider,
      'wrap',
      provider.wrap(material, this._binding(times, false)),
    );
    const info: ProtectionKeyInfo = { ...times, masterId: wrapped.masterId };
    if (!(await store.insert({ ...info, wrapped: wrapped.wrapped }))) {
      return undefined;
    }
    this._remember(provider, info, wrapped, material, false);
    return info;
  }

  /**
   * What a wrapped key is bound to: its id and its times, and, once it is revoked, that it is.
   * A wrapping opens only with the binding it was made with, so a revoked key never opens as a
   * live one.
   */
  private _binding(info: Omit<ProtectionKeyInfo, 'masterId'>, isRevoked: boolean): string {
    const live = `leyyo.protect.key.v1|${String(info.id)}|${info.createdAt}|${info.activatesAt}|${info.expiresAt}`;
    return isRevoked ? `${live}|revoked` : live;
  }

  /** The store of the ring: `dataProtection.get()`, read on every use, so a reset is seen. */
  private _storeOf(): ProtectionKeyStore {
    if (this._source === undefined) {
      // Only when key-ring.ts is loaded without data-protection.ts, which sets the source.
      throw new DeveloperError('leyyo.protect.no-source', 'The key ring has no store source', {
        fix: "Import the package's entry point, @leyyo/protect, never one of its files.",
      });
    }
    return this._source();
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
      'unwrapCacheMs',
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
    if (s.refreshMs * 2 > s.unwrapCacheMs) {
      problems.push('refreshMs is at most half of unwrapCacheMs');
    }
    if (problems.length > 0) {
      throw new DeveloperError(
        'leyyo.protect.invalid-settings',
        `ProtectSettings do not fit together: ${problems.join('; ')}`,
        {
          problems,
          hint: 'A new key must be known by every pod (refreshMs) before it becomes the default (activationDelayMs), and be made (renewBeforeMs) early enough to be active before the default key expires (keyLifetimeMs).',
          fix: 'Keep refreshMs < activationDelayMs <= renewBeforeMs < keyLifetimeMs and 2 * refreshMs <= unwrapCacheMs, e.g. the defaults: 1 hour, 2 days, 2 days, 90 days, and 1 day.',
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
   * Every key that is not revoked, with its material, newest first. Used by `Protector` for the
   * blind indexes a query looks for.
   */
  readable: () => keyRingImpl.readable(),
  /**
   * Sets where the ring finds the store it loads its keys from and writes new keys to: the `main`
   * of `dataProtection`, which sets it once.
   */
  useSource: (source: () => ProtectionKeyStore) => {
    keyRingImpl.useSource(source);
  },
};

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.protect.key-ring', () => {
  keyRingImpl.$testReset();
});
