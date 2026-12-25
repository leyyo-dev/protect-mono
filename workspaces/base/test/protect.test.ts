import { afterEach, beforeEach, describe, onTestFinished, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import {
  config,
  hub,
  logger,
  settings,
  tasks,
  testResets,
  type DeveloperError,
  developerWarnings,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  dataProtection,
  DATA_PROTECTION_KEY,
  keyRing,
  ProtectedPayloadExpiredError,
  ProtectedPayloadInvalidError,
  ProtectedTextMalformedError,
  ProtectionHost,
  ProtectionKeyNotFoundError,
  ProtectionKeyRevokedError,
  ProtectionKeyTamperedError,
  ProtectSettings,
  type ProtectionKeyChanges,
  type StoredProtectionKey,
} from '@leyyo/protect';
import { MemoryKeyStore } from '@leyyo/protect/testing';

const DAY = 86_400_000;
const MASTER_A = randomBytes(32).toString('base64');
const MASTER_B = randomBytes(32).toString('base64');
const START = new Date('2026-11-18T10:00:00Z').getTime();

/** Loads the config with the given master keys (`PROTECT_MASTER_KEYS`). */
function useMasters(...keys: string[]): void {
  config.$testReset();
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: keys.join(';') })] });
}

/** A ring on a memory store, loaded. */
async function ready(store = new MemoryKeyStore()): Promise<MemoryKeyStore> {
  dataProtection.attach('main', store);
  await keyRing.refresh();
  return store;
}

/** The id of the default key now (read again on every call). */
function defaultId(): number | undefined {
  return keyRing.defaultKey?.id;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(START);
  useMasters(MASTER_A);
});

afterEach(async () => {
  vi.useRealTimers();
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
  logger.$testReset();
});

describe('protect and unprotect', () => {
  test('[protect-t12] a text makes the round trip as base64url', async () => {
    await ready();
    const cookie = dataProtection.forPurpose('caller.cookie');
    const payload = cookie.protect('session=42; ü');
    assert.match(payload, /^[A-Za-z0-9_-]+$/);
    assert.equal(cookie.unprotect(payload), 'session=42; ü');
    assert.notEqual(cookie.protect('x'), cookie.protect('x'), 'a random nonce per payload');
  });

  test('[protect-t13] bytes make the round trip', async () => {
    await ready();
    const p = dataProtection.forPurpose('files');
    const bytes = randomBytes(100);
    assert.deepEqual(p.unprotectBytes(p.protectBytes(bytes)), bytes);
  });

  test('[protect-t57] a plain Uint8Array, not a Buffer, makes the round trip', async () => {
    await ready();
    const p = dataProtection.forPurpose('files');
    const bytes = new Uint8Array([0, 1, 2, 250, 255]);
    const payload = p.protectBytes(bytes);
    assert.ok(payload instanceof Uint8Array);
    // A copy into a plain Uint8Array, so unprotectBytes gets no Buffer either.
    const opened = p.unprotectBytes(new Uint8Array(payload));
    assert.ok(opened instanceof Uint8Array);
    assert.deepEqual([...opened], [...bytes]);
  });

  test('[protect-t46] a payload adds 50 bytes, 58 with an end (design section 5)', async () => {
    await ready();
    const p = dataProtection.forPurpose('files');
    const bytes = randomBytes(100);
    assert.equal(p.protectBytes(bytes).length, 100 + 50);
    assert.equal(p.protectBytes(bytes, { ttlMs: DAY }).length, 100 + 58);
    assert.equal(p.protect('').length, 67, 'base64url characters');
    assert.equal(p.protect('', { ttlMs: DAY }).length, 78);
  });

  test('[protect-t14] a payload of another purpose is invalid', async () => {
    await ready();
    const payload = dataProtection.forPurpose('caller.cookie').protect('x');
    const error = testTool.errorOf(() =>
      dataProtection.forPurpose('caller.csrf').unprotect(payload),
    );
    assert.ok(error instanceof ProtectedPayloadInvalidError);
    assert.equal(error.params['purpose'], 'caller.csrf');
  });

  test('[protect-t15] nested purposes read only their own chain', async () => {
    await ready();
    const a = dataProtection.forPurpose('a');
    const ab = a.forPurpose('b');
    assert.deepEqual(ab.purposes, ['a', 'b']);
    const payload = ab.protect('x');
    assert.equal(dataProtection.forPurpose('a').forPurpose('b').unprotect(payload), 'x');
    for (const other of [a, dataProtection.forPurpose('b'), dataProtection.forPurpose('a.b')]) {
      assert.ok(
        testTool.errorOf(() => other.unprotect(payload)) instanceof ProtectedPayloadInvalidError,
      );
    }
    // The purposes are written with their lengths: `ab` + `c` is not `a` + `bc`.
    const abc = dataProtection.forPurpose('ab').forPurpose('c').protect('x');
    assert.ok(
      testTool.errorOf(() =>
        dataProtection.forPurpose('a').forPurpose('bc').unprotect(abc),
      ) instanceof ProtectedPayloadInvalidError,
    );
  });

  test('[protect-t16] a changed, cut or foreign payload is invalid', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    const bytes = p.protectBytes(Buffer.from('hello'));
    for (const index of [0, 6, 25, 40, bytes.length - 1]) {
      const changed = Buffer.from(bytes);
      changed[index] = (changed[index] ?? 0) ^ 1;
      const error = testTool.errorOf(() => p.unprotectBytes(changed));
      // The key id (bytes 1-4) changed is an unknown key; anything else fails the tag.
      assert.ok(
        error instanceof ProtectedPayloadInvalidError ||
          error instanceof ProtectionKeyNotFoundError,
        `byte ${String(index)}`,
      );
    }
    assert.ok(
      testTool.errorOf(() => p.unprotectBytes(bytes.subarray(0, 20))) instanceof
        ProtectedPayloadInvalidError,
    );
    assert.ok(
      testTool.errorOf(() => p.unprotect('not a payload!')) instanceof ProtectedPayloadInvalidError,
    );
    assert.ok(testTool.errorOf(() => p.unprotect('')) instanceof ProtectedPayloadInvalidError);
  });

  test('[protect-t53] only the canonical base64url text of a payload or a signature opens', async () => {
    await ready();
    const p = dataProtection.forPurpose('velo.account.reset-link');
    const ALPHABET = Array.from({ length: 64 }, (_, index) =>
      Buffer.from([index << 2])
        .toString('base64url')
        .charAt(0),
    );
    // Other texts that Buffer.from(text, 'base64url') reads as the same bytes: another last
    // character (its unused low bits), or one more character.
    const spellingsOf = (text: string): string[] => {
      const bytes = Buffer.from(text, 'base64url');
      return ALPHABET.flatMap((c) => [text.slice(0, -1) + c, text + c]).filter(
        (t) => t !== text && Buffer.from(t, 'base64url').equals(bytes),
      );
    };
    const payload = p.protect('user-42');
    const payloadSpellings = spellingsOf(payload);
    assert.ok(payloadSpellings.length > 0, 'the payload has other spellings');
    for (const other of payloadSpellings) {
      assert.ok(
        testTool.errorOf(() => p.unprotect(other)) instanceof ProtectedPayloadInvalidError,
        other,
      );
    }
    assert.equal(p.unprotect(payload), 'user-42');
    const signature = p.sign('/v1/reset?user=42');
    const signatureSpellings = spellingsOf(signature);
    assert.ok(signatureSpellings.length > 0, 'the signature has other spellings');
    for (const other of signatureSpellings) {
      assert.ok(
        testTool.errorOf(() => {
          p.verify('/v1/reset?user=42', other);
        }) instanceof ProtectedPayloadInvalidError,
        other,
      );
    }
    assert.doesNotThrow(() => {
      p.verify('/v1/reset?user=42', signature);
    });
  });

  test('[protect-t17] a payload of a key the ring does not know fails and reloads the ring', async () => {
    const store = await ready();
    const p = dataProtection.forPurpose('t');
    const bytes = Buffer.from(p.protectBytes(Buffer.from('x')));
    bytes.writeUInt32BE(77, 1);
    const list = vi.spyOn(store, 'list');
    const error = testTool.errorOf(() => p.unprotectBytes(bytes));
    assert.ok(error instanceof ProtectionKeyNotFoundError);
    assert.equal(error.params['keyId'], 77);
    await testTool.flush();
    assert.equal(list.mock.calls.length, 1, 'one reload in the background');
    testTool.errorOf(() => p.unprotectBytes(bytes));
    assert.equal(list.mock.calls.length, 1, 'at most one reload per unknownKeyRefreshMs');
  });

  test('[protect-t18] a payload with a ttl or an end expires', async () => {
    await ready();
    const p = dataProtection.forPurpose('reset-link');
    const short = p.protect('u1', { ttlMs: 60_000 });
    const until = p.protect('u1', { expiresAt: new Date(START + 120_000) });
    assert.equal(p.unprotect(short), 'u1');
    vi.setSystemTime(START + 60_000);
    const error = testTool.errorOf(() => p.unprotect(short));
    assert.ok(error instanceof ProtectedPayloadExpiredError);
    assert.equal(error.params['expiredAt'], new Date(START + 60_000).toISOString());
    assert.equal(p.unprotect(until), 'u1');
    vi.setSystemTime(START + 120_000);
    assert.ok(testTool.errorOf(() => p.unprotect(until)) instanceof ProtectedPayloadExpiredError);
  });

  test('[protect-t19] wrong ends and purposes are developer errors', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    assert.equal(
      testTool.codeOf(() => p.protect('x', { ttlMs: 0 })),
      'leyyo.protect.invalid-expiry',
    );
    assert.equal(
      testTool.codeOf(() => p.protect('x', { ttlMs: 5, expiresAt: new Date() })),
      'leyyo.protect.invalid-expiry',
    );
    assert.equal(
      testTool.codeOf(() => p.protect('x', { expiresAt: 'not a date' })),
      'leyyo.protect.invalid-expiry',
    );
    assert.equal(
      testTool.codeOf(() => dataProtection.forPurpose(' ')),
      'leyyo.protect.invalid-purpose',
    );
    assert.equal(
      testTool.codeOf(() => p.forPurpose('x'.repeat(257))),
      'leyyo.protect.invalid-purpose',
    );
  });

  test('[protect-t20] nothing is protected before the ring is loaded', () => {
    dataProtection.attachMemory();
    assert.equal(dataProtection.isConfigured, true);
    assert.equal(dataProtection.isReady, false);
    assert.equal(
      testTool.codeOf(() => dataProtection.forPurpose('t').protect('x')),
      'leyyo.protect.not-ready',
    );
  });

  test('[protect-t21] the root is found on globalThis by packages that do not import it', () => {
    assert.equal(
      (globalThis as Record<symbol, unknown>)[Symbol.for(DATA_PROTECTION_KEY)],
      dataProtection,
    );
  });
});

describe('the key ring', () => {
  test('[protect-t22] the first key is active at once, wrapped in the store', async () => {
    const store = await ready();
    const [key] = keyRing.keys;
    assert.equal(keyRing.keys.length, 1);
    assert.equal(key?.id, 1);
    assert.equal(key.activatesAt, new Date(START).toISOString());
    assert.equal(key.expiresAt, new Date(START + 90 * DAY).toISOString());
    assert.equal(defaultId(), 1);
    const [record] = store.records;
    assert.equal(record?.wrapped.length, 80, 'base64url of nonce, key and tag (60 bytes)');
    assert.deepEqual(Object.keys(record).sort(), [
      'activatesAt',
      'createdAt',
      'expiresAt',
      'id',
      'masterId',
      'wrapped',
    ]);
  });

  test('[protect-t23] rotation: a new key before expiry, the default after the delay, old payloads still read', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    const old = p.protect('old');
    // Not yet within renewBeforeMs (2 days) of the expiry: nothing to do.
    vi.setSystemTime(START + 87 * DAY);
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 1);
    // Within it: key 2 is made, active after activationDelayMs (2 days).
    vi.setSystemTime(START + 88.5 * DAY);
    await keyRing.refresh();
    assert.deepEqual(
      keyRing.keys.map((k) => k.id),
      [1, 2],
    );
    assert.equal(keyRing.keys[1]?.activatesAt, new Date(START + 90.5 * DAY).toISOString());
    assert.equal(defaultId(), 1, 'the new key waits for its activation');
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 2, 'a pending key is not made twice');
    vi.setSystemTime(START + 90.5 * DAY);
    assert.equal(defaultId(), 2);
    const fresh = p.protect('new');
    assert.equal(p.unprotect(old), 'old');
    assert.equal(p.unprotect(fresh), 'new');
    assert.equal(Buffer.from(fresh, 'base64url').readUInt32BE(1), 2);
  });

  test('[protect-t24] between the expiry and the next activation the latest key still protects', async () => {
    await ready();
    vi.setSystemTime(START + 89.5 * DAY);
    await keyRing.refresh();
    vi.setSystemTime(START + 90.2 * DAY);
    assert.equal(defaultId(), 1);
    const p = dataProtection.forPurpose('t');
    assert.equal(p.unprotect(p.protect('x')), 'x');
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 2, 'no key made while the next one waits');
  });

  test('[protect-t25] a ring whose keys all expired gets a key active at once', async () => {
    await ready();
    vi.setSystemTime(START + 200 * DAY);
    await keyRing.refresh();
    assert.equal(defaultId(), 2);
    assert.equal(keyRing.defaultKey?.activatesAt, new Date(START + 200 * DAY).toISOString());
  });

  test('[protect-t26] revocation: payloads of the key fail, a new default is made at once', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    await keyRing.revoke(1, 'leaked in a log');
    const error = testTool.errorOf(() => p.unprotect(payload));
    assert.ok(error instanceof ProtectionKeyRevokedError);
    assert.equal(error.params['keyId'], 1);
    assert.equal(keyRing.keys[0]?.revokeReason, 'leaked in a log');
    assert.equal(defaultId(), 2);
    assert.equal(p.unprotect(p.protect('y')), 'y');
    assert.equal(await testTool.rejectionCodeOf(keyRing.revoke(9)), 'leyyo.protect.unknown-key');
  });

  test('[protect-t146] revoking the default while the next key waits for its activation makes a key at once', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    vi.setSystemTime(START + 88.5 * DAY);
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 2);
    assert.equal(defaultId(), 1);
    await keyRing.revoke(1, 'leaked');
    assert.equal(defaultId(), 3);
    assert.equal(p.unprotect(p.protect('x')), 'x');
    // Once only: the next refresh finds a key that protects.
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 3);
  });

  test('[protect-t147] an expired key in its grace covers the wait of the next one: no third key is made', async () => {
    await ready();
    await keyRing.create({ activatesAt: new Date(START + 92 * DAY) });
    vi.setSystemTime(START + 91 * DAY);
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 2);
    assert.equal(defaultId(), 1);
  });

  test('[protect-t27] master key rotation: the old master unwraps, the new one wraps, rewrap moves every key', async () => {
    const store = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    useMasters(MASTER_B, MASTER_A);
    await keyRing.create({ activatesAt: new Date(START) });
    const [first, second] = store.records;
    assert.notEqual(first?.masterId, second?.masterId, 'the new key is wrapped by the new master');
    assert.equal(keyRing.keys.length, 2);
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(await keyRing.rewrap(), 1);
    assert.equal(store.records[0]?.masterId, store.records[1]?.masterId);
    // The old master can go now.
    useMasters(MASTER_B);
    await keyRing.load();
    assert.equal(keyRing.keys.length, 2);
    assert.equal(p.unprotect(payload), 'x');
    // A key whose master is gone is left out of the ring (logged), its payloads unknown.
    await keyRing.create({ activatesAt: new Date(START) });
    const late = p.protect('y');
    const third = store.records[2];
    assert.ok(third !== undefined);
    await store.update(third.id, { masterId: 'gone' });
    await keyRing.load();
    assert.equal(keyRing.keys.length, 2);
    assert.ok(testTool.errorOf(() => p.unprotect(late)) instanceof ProtectionKeyNotFoundError);
    // With every master gone, the load stops instead (protect-t54).
    useMasters(MASTER_A);
    assert.equal(
      await testTool.rejectionCodeOf(keyRing.load()),
      'leyyo.protect.master-key-mismatch',
    );
  });

  test('[protect-t28] two pods making the first key at once leave one key and one default', async () => {
    const store = new MemoryKeyStore();
    // Both pods found the store empty and write at once: the first write waits for the second.
    const insert = store.insert.bind(store);
    const tried: number[] = [];
    let release: (() => void) | undefined;
    vi.spyOn(store, 'insert').mockImplementation(async (key) => {
      tried.push(key.id);
      if (release === undefined) {
        await new Promise<void>((resolve) => {
          release = resolve;
          setTimeout(resolve, 200);
        });
      } else {
        release();
      }
      return insert(key);
    });
    dataProtection.attach('main', store);
    vi.useRealTimers();
    await Promise.all([keyRing.refresh(), keyRing.refresh()]);
    assert.deepEqual(tried, [1, 1], 'both pods tried the same next id');
    assert.equal(store.records.length, 1);
    assert.equal(keyRing.keys.length, 1);
    assert.equal(defaultId(), 1);
  });

  test('[protect-t29] a store that refuses the id makes the pod load the other key', async () => {
    const store = new MemoryKeyStore();
    const insert = store.insert.bind(store);
    let other: StoredProtectionKey | undefined;
    vi.spyOn(store, 'insert').mockImplementation(async (key) => {
      if (other === undefined) {
        // Another pod wins the race with its own key under the same id.
        other = { ...key, createdAt: new Date(START - 1).toISOString() };
        await insert({ ...key });
        return false;
      }
      return insert(key);
    });
    await ready(store);
    assert.equal(store.records.length, 1);
    assert.equal(defaultId(), 1);
  });

  test('[protect-t30] listeners hear of new keys and revocations', async () => {
    const heard: number[][] = [];
    const stop = keyRing.onChange((keys) => heard.push(keys.map((k) => k.id)));
    await ready();
    await keyRing.load();
    await keyRing.revoke(1);
    stop();
    await keyRing.create();
    assert.deepEqual(heard, [[1], [1], [1, 2]]);
  });

  test('[protect-t71] broadcast: a change of the keys is published once, and a pod that hears it loads the ring again', async () => {
    type Deliver = (topic: string, key: string | undefined, data: unknown) => Promise<void>;
    const heard: Deliver[] = [];
    const published: unknown[] = [];
    hub.useTopics({
      subscribe: (_topics, handler) => {
        heard.push(handler);
        return Promise.resolve(() => Promise.resolve());
      },
    });
    onTestFinished(async () => {
      await hub.stop();
      hub.$testReset();
    });
    keyRing.broadcast({
      topic: 'velo.keys-changed',
      publish: (topic, data) => {
        published.push({ topic, data });
        return Promise.resolve();
      },
    });
    await hub.start();
    await hub.whenSynced();
    const store = new MemoryKeyStore();
    await ready(store);
    // The first load of a pod publishes nothing; the key it made after it does.
    const made = { topic: 'velo.keys-changed', data: { reason: 'keys-changed' } };
    testMatch.same(published, [made]);
    // A revocation of the default is two changes: the revoked key, then the key made in its place.
    await keyRing.revoke(1);
    testMatch.same(published, [made, made, made]);
    // Another pod revoked the new default: this pod learns of it from the topic, and does not
    // publish what it heard.
    const [latest] = store.records.filter((r) => r.revokedAt === undefined);
    assert.ok(latest);
    await store.update(latest.id, { revokedAt: new Date().toISOString() });
    assert.equal(keyRing.keys.find((k) => k.id === latest.id)?.revokedAt, undefined);
    const deliver = heard.at(-1);
    assert.ok(deliver);
    await deliver('velo.keys-changed', undefined, { reason: 'keys-changed' });
    assert.notEqual(keyRing.keys.find((k) => k.id === latest.id)?.revokedAt, undefined);
    testMatch.same(published, [made, made, made]);
  });

  test('[protect-t72] broadcast twice is a developer error', () => {
    const options = { topic: 'velo.keys-changed', publish: () => Promise.resolve() };
    keyRing.broadcast(options);
    assert.equal(
      testTool.codeOf(() => {
        keyRing.broadcast(options);
      }),
      'leyyo.protect.broadcast-set',
    );
  });

  test('[protect-t31] only the newest maxKeys are held', async () => {
    await ready();
    settings.load();
    settings.$testSet(ProtectSettings, { maxKeys: 2 });
    await keyRing.create();
    await keyRing.create();
    assert.deepEqual(
      keyRing.keys.map((k) => k.id),
      [2, 3],
    );
  });

  test('[protect-t59] keys are never deleted from the store: revoked keys and keys past maxKeys stay', async () => {
    const store = await ready();
    settings.load();
    settings.$testSet(ProtectSettings, { maxKeys: 2 });
    await keyRing.create();
    await keyRing.revoke(1, 'leaked in a log');
    await keyRing.create();
    await keyRing.refresh();
    assert.ok(!keyRing.keys.some((k) => k.id === 1), 'the ring holds only the newest keys');
    testMatch.same(
      store.records.map((r) => [r.id, r.revokeReason]),
      [
        [1, 'leaked in a log'],
        [2, undefined],
        // Made at once by the revocation: key 2 waits for its activation.
        [3, undefined],
        [4, undefined],
      ],
    );
  });
});

describe('a revocation cannot be lifted in the store (protect-3)', () => {
  /** Loads the config with a master key and the ids of `PROTECT_REVOKED_KEYS`. */
  function useRevoked(...ids: number[]): void {
    config.$testReset();
    config.load({
      sources: [
        testTool.source({ PROTECT_MASTER_KEYS: MASTER_A, PROTECT_REVOKED_KEYS: ids.join(';') }),
      ],
    });
  }

  /** What a writer of the store does: removes the revocation, with `record` puts it back whole. */
  async function lift(
    store: MemoryKeyStore,
    id: number,
    record?: StoredProtectionKey,
  ): Promise<void> {
    await store.update(id, {
      revokedAt: undefined,
      revokeReason: undefined,
      ...(record === undefined ? {} : { wrapped: record.wrapped, masterId: record.masterId }),
    } as unknown as ProtectionKeyChanges);
  }

  /** A pod that starts now: it remembers nothing of the ring. */
  async function restart(): Promise<void> {
    keyRing.$testReset();
    await keyRing.refresh();
  }

  /** A store with key 1 revoked (key 2 is the default), the record of key 1 before, a payload of it. */
  async function revoked(): Promise<{
    store: MemoryKeyStore;
    before: StoredProtectionKey;
    payload: string;
  }> {
    const store = await ready();
    const [before] = store.records;
    assert.ok(before !== undefined);
    const payload = dataProtection.forPurpose('t').protect('x');
    await keyRing.revoke(1, 'leaked');
    return { store, before, payload };
  }

  test('[protect-t87] a revocation wraps the key again, as a revoked one; a pod that starts reads it as revoked', async () => {
    const { store, before, payload } = await revoked();
    const [after] = store.records;
    assert.notEqual(after?.wrapped, before.wrapped);
    assert.equal(after?.revokedAt, new Date(START).toISOString());
    await restart();
    assert.deepEqual(keyRing.tampered, []);
    const error = testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload));
    assert.ok(error instanceof ProtectionKeyRevokedError);
    assert.ok(!(error instanceof ProtectionKeyTamperedError));
  });

  test('[protect-t88] attack: revokedAt removed from the record; the key stays revoked and its payloads say tampered', async () => {
    const { store, payload } = await revoked();
    const p = dataProtection.forPurpose('t');
    await lift(store, 1);
    assert.equal(store.records[0]?.revokedAt, undefined);
    // Also on a pod that never saw the revocation, and without PROTECT_REVOKED_KEYS.
    await restart();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.equal(defaultId(), 2);
    const error = testTool.errorOf(() => p.unprotect(payload));
    assert.ok(error instanceof ProtectionKeyTamperedError);
    assert.ok(error instanceof ProtectionKeyRevokedError, 'handled where a revoked key is');
    assert.equal(error.params['keyId'], 1);
    assert.equal(p.blindAll('x').length, 1, 'no index under the key');
  });

  test('[protect-t89] attack: the record put back as it was before; a running pod remembers the revocation', async () => {
    const { store, before, payload } = await revoked();
    await lift(store, 1, before);
    assert.deepEqual(
      { ...store.records[0] },
      { ...before, revokeReason: undefined, revokedAt: undefined },
    );
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.equal(defaultId(), 2);
    const error = testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload));
    assert.ok(error instanceof ProtectionKeyTamperedError);
  });

  test('[protect-t90] attack: the record put back before a pod starts; PROTECT_REVOKED_KEYS keeps the key revoked', async () => {
    const { store, before, payload } = await revoked();
    await lift(store, 1, before);
    useRevoked(1);
    await restart();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.equal(defaultId(), 2);
    const error = testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload));
    assert.ok(error instanceof ProtectionKeyTamperedError);
  });

  test('[protect-t91] the stated limit: without PROTECT_REVOKED_KEYS a pod that starts after the record was put back reads it as live', async () => {
    const { store, before, payload } = await revoked();
    await lift(store, 1, before);
    await restart();
    assert.deepEqual(keyRing.tampered, []);
    assert.equal(dataProtection.forPurpose('t').unprotect(payload), 'x');
  });

  test('[protect-t92] a signature of a key whose revocation was lifted is refused as tampered', async () => {
    const store = await ready();
    const p = dataProtection.forPurpose('t');
    const signature = p.sign('x');
    await keyRing.revoke(1);
    await lift(store, 1);
    await restart();
    assert.ok(
      testTool.errorOf(() => {
        p.verify('x', signature);
      }) instanceof ProtectionKeyTamperedError,
    );
  });

  test('[protect-t93] revoking the key again writes the revocation back', async () => {
    const { store, before, payload } = await revoked();
    await lift(store, 1, before);
    await keyRing.refresh();
    await keyRing.revoke(1, 'again');
    assert.deepEqual(keyRing.tampered, []);
    assert.equal(store.records[0]?.revokeReason, 'again');
    await restart();
    assert.deepEqual(keyRing.tampered, []);
    const error = testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload));
    assert.ok(error instanceof ProtectionKeyRevokedError);
    assert.ok(!(error instanceof ProtectionKeyTamperedError));
  });

  test('[protect-t94] a key revoked by an older version (revokedAt only) is revoked, and rewrap seals it', async () => {
    const store = await ready();
    const payload = dataProtection.forPurpose('t').protect('x');
    await store.update(1, { revokedAt: new Date(START).toISOString() });
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, []);
    assert.ok(
      testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload)) instanceof
        ProtectionKeyRevokedError,
    );
    assert.equal(await keyRing.rewrap(), 1);
    assert.equal(await keyRing.rewrap(), 0);
    await lift(store, 1);
    await restart();
    assert.deepEqual(keyRing.tampered, [1]);
  });

  test('[protect-t95] a revoked key stays sealed through a master key rotation; the old record then no longer unwraps', async () => {
    const { store, before, payload } = await revoked();
    useMasters(MASTER_B, MASTER_A);
    assert.equal(await keyRing.rewrap(), 2);
    useMasters(MASTER_B);
    await lift(store, 1);
    await restart();
    assert.deepEqual(keyRing.tampered, [1]);
    // The record of before the revocation is wrapped by the master key that is gone.
    await lift(store, 1, before);
    await restart();
    assert.deepEqual(
      keyRing.keys.map((k) => k.id),
      [2],
    );
    const error = testTool.errorOf(() => dataProtection.forPurpose('t').unprotect(payload));
    assert.ok(error instanceof ProtectionKeyNotFoundError);
  });

  test('[protect-t96] a key listed in PROTECT_REVOKED_KEYS and revoked in the store is not tampered; a listed key the store never revoked protects nothing', async () => {
    const { store } = await revoked();
    useRevoked(1, 2);
    await restart();
    // Key 1 is revoked in both; key 2 only in the list, so the store was changed or is behind.
    assert.deepEqual(keyRing.tampered, [2]);
    assert.equal(defaultId(), 3);
    assert.equal(store.records.length, 3);
  });
});

describe('settings and config', () => {
  test('[protect-t32] settings that do not fit together are a developer error', async () => {
    settings.load();
    const cases: Partial<ProtectSettings>[] = [
      { refreshMs: 3 * DAY },
      { activationDelayMs: 3 * DAY },
      { renewBeforeMs: 90 * DAY },
      { keyLifetimeMs: -1 },
      { maxKeys: 1.5 },
    ];
    for (const values of cases) {
      settings.$testReset();
      settings.load();
      settings.$testSet(ProtectSettings, values);
      dataProtection.$testReset();
      dataProtection.attachMemory();
      const error = (await testTool.rejectionOf(keyRing.refresh())) as DeveloperError;
      assert.equal(error.code, 'leyyo.protect.invalid-settings', JSON.stringify(values));
    }
  });

  test('[protect-t33] missing or wrong master keys are developer errors, without their values', async () => {
    dataProtection.attachMemory();
    // Unset, and no master key provider that wraps instead.
    config.$testReset();
    config.load({ sources: [testTool.source({})] });
    assert.equal(await testTool.rejectionCodeOf(keyRing.refresh()), 'leyyo.protect.no-master-key');
    useMasters(MASTER_A, randomBytes(16).toString('base64'));
    const error = (await testTool.rejectionOf(keyRing.refresh())) as DeveloperError;
    assert.equal(error.code, 'leyyo.protect.invalid-master-key');
    assert.equal(error.params['index'], 1);
    assert.equal(JSON.stringify(error.params).includes(MASTER_A), false);
  });

  test('[protect-t69] a pod that cannot unwrap the newest live key makes no key of its own, and says why', async () => {
    const store = await ready();
    // The rest of the pods have the new master first: the next key, 2, is wrapped by it.
    useMasters(MASTER_B, MASTER_A);
    await keyRing.revoke(1, 'rotated');
    await keyRing.refresh();
    assert.notEqual(store.records[1]?.masterId, store.records[0]?.masterId);
    assert.deepEqual(
      store.records.map((r) => [r.id, r.revokedAt === undefined]),
      [
        [1, false],
        [2, true],
      ],
    );
    // A fresh pod with the stale list sees key 1 revoked and key 2 unreadable: it would need a key
    // now.
    await testResets.$testRun();
    const lines = logger.$testCapture();
    useMasters(MASTER_A);
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(store.records.length, 2, 'no key 3 that would fork the ring');
    const said = lines.find((l) => l.message.startsWith('no protection key is made'));
    testMatch.like(said, { level: 'error', fields: { keyIds: [2] } });
  });

  test('[protect-t70] past its expiry by more than renewBeforeMs the latest key protects no more; its payloads still open', async () => {
    await ready();
    const p = dataProtection.forPurpose('t');
    const old = p.protect('x');
    const expiresAt = Date.parse(keyRing.keys[0]?.expiresAt ?? '');
    const lines = logger.$testCapture();
    // Within the grace (2 days by default) it still protects, with a warning.
    vi.setSystemTime(expiresAt + DAY);
    assert.equal(p.unprotect(p.protect('y')), 'y');
    vi.setSystemTime(expiresAt + 3 * DAY);
    assert.throws(() => p.protect('z'), ProtectionKeyNotFoundError);
    assert.throws(() => p.sign('z'), ProtectionKeyNotFoundError);
    assert.equal(p.unprotect(old), 'x');
    const errors = () => lines.filter((l) => l.message.includes('expired past its grace'));
    assert.equal(errors().length, 1, 'logged once, not on every call');
    vi.setSystemTime(expiresAt + 3 * DAY + 3_600_000);
    assert.throws(() => p.protect('z'), ProtectionKeyNotFoundError);
    assert.equal(errors().length, 2, 'and again an hour later');
  });

  test('[protect-t54] a store whose keys none of the master keys unwraps stops the load, no key is made', async () => {
    const store = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    // Another environment's master, or the old one removed before rewrap.
    useMasters(MASTER_B);
    const error = (await testTool.rejectionOf(keyRing.refresh())) as DeveloperError;
    assert.equal(error.code, 'leyyo.protect.master-key-mismatch');
    assert.equal(error.params['keys'], 1);
    assert.equal(JSON.stringify(error.params).includes(MASTER_A), false);
    assert.equal(JSON.stringify(error.params).includes(MASTER_B), false);
    assert.equal(store.records.length, 1, 'no key under the wrong master');
    assert.equal(keyRing.keys.length, 1, 'the ring keeps what it held');
    assert.equal(p.unprotect(payload), 'x');
    // A fresh pod on the wrong master does not start.
    await testResets.$testRun();
    useMasters(MASTER_B);
    dataProtection.attach('main', store);
    assert.equal(
      await testTool.rejectionCodeOf(keyRing.refresh()),
      'leyyo.protect.master-key-mismatch',
    );
    assert.equal(keyRing.isLoaded, false);
    assert.equal(store.records.length, 1);
    // An empty store still gets its first key under any master.
    dataProtection.$testReset();
    await ready(new MemoryKeyStore());
    assert.equal(keyRing.keys.length, 1);
  });

  test('[protect-t34] a ring without a store loads from a memory main in test, refused in production without a reason', async () => {
    await keyRing.refresh();
    assert.equal(dataProtection.isConfigured, true);
    assert.equal(keyRing.keys.length, 1);
    await testResets.$testRun();
    useMasters(MASTER_A);
    vi.stubEnv('DEPLOY_ENV', 'production');
    onTestFinished(() => {
      vi.unstubAllEnvs();
    });
    assert.equal(await testTool.rejectionCodeOf(keyRing.refresh()), 'leyyo.protect.memory-refused');
    assert.equal(dataProtection.isConfigured, false, 'a refused main is not kept');
    dataProtection.attachMemory('main', { memory: { reason: 'a demo deploy' } });
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 1);
  });

  test('[protect-t139] an empty reason of the option never hides the variable: the memory key store runs and is logged once with the reason of the variable', async () => {
    vi.stubEnv('DEPLOY_ENV', 'production');
    onTestFinished(() => {
      vi.unstubAllEnvs();
    });
    config.$testReset();
    config.load({
      sources: [
        testTool.source({
          PROTECT_MASTER_KEYS: MASTER_A,
          PROTECT_MEMORY_REASON: 'a preview deploy',
        }),
      ],
    });
    const warned = vi.spyOn(developerWarnings, 'warn');
    onTestFinished(() => {
      warned.mockRestore();
    });
    dataProtection.attachMemory('main', { memory: { reason: ' ' } });
    await keyRing.refresh();
    await keyRing.refresh();
    assert.equal(keyRing.keys.length, 1);
    assert.deepEqual(
      warned.mock.calls
        .filter((c) => c[0] === 'leyyo.protect.memory.exception')
        .map((c) => c[2]?.['reason']),
      ['a preview deploy'],
    );
  });

  test('[protect-t140] the key store is checked where the ring first reads it, with no start: undecided before the config stage, then refused without a reason and logged once with one', () => {
    vi.stubEnv('DEPLOY_ENV', 'production');
    const warned = vi.spyOn(developerWarnings, 'warn');
    onTestFinished(() => {
      warned.mockRestore();
      vi.unstubAllEnvs();
    });
    const logged = (): (Record<string, unknown> | undefined)[] =>
      warned.mock.calls.filter((c) => c[0] === 'leyyo.protect.memory.exception').map((c) => c[2]);
    config.$testReset();
    const early = dataProtection.attachMemory();
    // Before the config stage the variable cannot be read: nothing is decided yet.
    assert.equal(dataProtection.get(), early);
    config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER_A })] });
    for (let attempt = 0; attempt < 2; attempt++) {
      assert.equal(
        testTool.codeOf(() => dataProtection.get()),
        'leyyo.protect.memory-refused',
      );
    }
    dataProtection.$testReset();
    assert.equal(
      testTool.codeOf(() => dataProtection.get()),
      'leyyo.protect.memory-refused',
    );
    assert.equal(dataProtection.isConfigured, false, 'a refused main is not kept');
    assert.deepEqual(logged(), []);

    const stated = dataProtection.attachMemory('main', { memory: { reason: 'one pod' } });
    assert.equal(dataProtection.get(), stated);
    assert.equal(dataProtection.get(), stated);
    assert.deepEqual(
      logged().map((i) => i?.['reason']),
      ['one pod'],
    );
    assert.match(String(logged()[0]?.['hint']), /taken as given and cannot be checked/);
  });

  test('[protect-t63] key stores are kept by name: a taken, a bad or an unknown name is a developer error', () => {
    assert.equal(dataProtection.find(), undefined);
    assert.equal(
      testTool.codeOf(() => dataProtection.get('audit')),
      'leyyo.protect.unknown',
    );
    const store = new MemoryKeyStore();
    assert.equal(dataProtection.attach('main', store), store);
    assert.equal(dataProtection.get(), store);
    assert.equal(
      testTool.codeOf(() => dataProtection.attachMemory()),
      'leyyo.protect.name-taken',
    );
    assert.equal(
      testTool.codeOf(() => dataProtection.attach('Audit', new MemoryKeyStore())),
      'leyyo.protect.invalid-name',
    );
    assert.deepEqual(dataProtection.names, ['main']);
  });
});

describe('the host', () => {
  test('[protect-t35] loads the ring at bootstrap and stops at the drain', async () => {
    vi.useRealTimers();
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    const lifecycle = testTool.lifecycle([ProtectionHost]);
    await lifecycle.start();
    try {
      assert.equal(dataProtection.isReady, true);
      assert.equal(store.records.length, 1);
    } finally {
      await lifecycle.stop();
    }
  });

  test('[protect-t66] loads no ring in a dry run of a schema task, whose collection may not exist yet', async () => {
    vi.useRealTimers();
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    tasks.$testRequest('core.schema', ['--dry-run']);
    onTestFinished(() => {
      tasks.$testReset();
    });
    // The task runs in the start and shuts the application down after it.
    await testTool.lifecycle([ProtectionHost]).start();
    assert.equal(dataProtection.isReady, false);
    assert.equal(store.records.length, 0);
  });
});

describe('signatures', () => {
  const LINK = '/v1/newsletters/unsubscribe?email=ayla.demir%40velo.example&list=weekly';

  test('[protect-t36] a text keeps readable and its signature holds', async () => {
    await ready();
    const links = dataProtection.forPurpose('velo.notification.unsubscribe-link');
    const signature = links.sign(LINK);
    assert.match(signature, /^[A-Za-z0-9_-]{51}$/);
    assert.equal(links.sign(LINK), signature, 'the same key, text and end give the same signature');
    assert.doesNotThrow(() => {
      links.verify(LINK, signature);
    });
  });

  test('[protect-t68] a lone surrogate is refused: in a purpose, a text to protect or sign, and a text to verify', async () => {
    await ready();
    // UTF-8 writes every lone surrogate as U+FFFD: these would share their bytes.
    const lone = ['\uD800', '\uDFFF'];
    for (const text of lone) {
      assert.equal(
        testTool.codeOf(() => dataProtection.forPurpose(`velo.${text}`)),
        'leyyo.protect.invalid-purpose',
      );
    }
    const links = dataProtection.forPurpose('velo.links');
    for (const text of lone) {
      assert.throws(() => links.sign(`a${text}`), ProtectedTextMalformedError);
      assert.throws(() => links.protect(`a${text}`), ProtectedTextMalformedError);
    }
    // The replacement character itself is a well-formed text; a lone surrogate never verifies for it.
    const signature = links.sign('a\uFFFD');
    assert.doesNotThrow(() => {
      links.verify('a\uFFFD', signature);
    });
    for (const text of lone) {
      assert.throws(() => {
        links.verify(`a${text}`, signature);
      }, ProtectedPayloadInvalidError);
    }
    assert.equal(links.unprotect(links.protect('a\uFFFD')), 'a\uFFFD');
  });

  test('[protect-t37] another text, another purpose, a changed or foreign signature is invalid', async () => {
    await ready();
    const links = dataProtection.forPurpose('velo.notification.unsubscribe-link');
    const signature = links.sign(LINK);
    const bytes = Buffer.from(signature, 'base64url');
    const changed = Buffer.from(bytes);
    changed[20] = (changed[20] ?? 0) ^ 1;
    const cases: [string, () => void][] = [
      [
        'another text',
        () => {
          links.verify(`${LINK}&list=all`, signature);
        },
      ],
      [
        'another purpose',
        () => {
          dataProtection.forPurpose('velo.account.reset-link').verify(LINK, signature);
        },
      ],
      [
        'a nested purpose',
        () => {
          links.forPurpose('x').verify(LINK, signature);
        },
      ],
      [
        'a changed MAC',
        () => {
          links.verify(LINK, changed.toString('base64url'));
        },
      ],
      [
        'a cut signature',
        () => {
          links.verify(LINK, signature.slice(0, 40));
        },
      ],
      [
        'not base64url',
        () => {
          links.verify(LINK, `${signature.slice(1)}=`);
        },
      ],
      [
        'a protected payload',
        () => {
          links.verify(LINK, links.protect(LINK));
        },
      ],
      [
        'empty',
        () => {
          links.verify(LINK, '');
        },
      ],
    ];
    for (const [name, run] of cases) {
      assert.ok(testTool.errorOf(run) instanceof ProtectedPayloadInvalidError, name);
    }
    // A protector of the same purpose cannot read a signature as a payload either.
    assert.ok(
      testTool.errorOf(() => links.unprotect(signature)) instanceof ProtectedPayloadInvalidError,
    );
  });

  test('[protect-t38] a signature with an end is refused after it, and its end cannot be moved', async () => {
    await ready();
    const links = dataProtection.forPurpose('velo.account.verify-email');
    const signature = links.sign(LINK, { ttlMs: 60_000 });
    assert.match(signature, /^[A-Za-z0-9_-]{62}$/);
    vi.setSystemTime(START + 59_999);
    links.verify(LINK, signature);
    const later = Buffer.from(signature, 'base64url');
    later.writeBigUInt64BE(BigInt(START + DAY), 6);
    assert.ok(
      testTool.errorOf(() => {
        links.verify(LINK, later.toString('base64url'));
      }) instanceof ProtectedPayloadInvalidError,
    );
    vi.setSystemTime(START + 60_000);
    const error = testTool.errorOf(() => {
      links.verify(LINK, signature);
    });
    assert.ok(error instanceof ProtectedPayloadExpiredError);
    assert.equal(error.params['expiredAt'], new Date(START + 60_000).toISOString());
    const fixed = links.sign(LINK, { expiresAt: new Date(START + DAY) });
    links.verify(LINK, fixed);
    assert.equal(
      testTool.codeOf(() => links.sign(LINK, { ttlMs: 0 })),
      'leyyo.protect.invalid-expiry',
    );
  });

  test('[protect-t39] a signature of an older key holds after rotation, not after its revocation', async () => {
    await ready();
    const links = dataProtection.forPurpose('t');
    const signature = links.sign(LINK);
    await keyRing.create({ activatesAt: new Date(START) });
    assert.equal(defaultId(), 2);
    assert.notEqual(links.sign(LINK), signature);
    links.verify(LINK, signature);
    await keyRing.revoke(1);
    const error = testTool.errorOf(() => {
      links.verify(LINK, signature);
    });
    assert.ok(error instanceof ProtectionKeyRevokedError);
    assert.equal(error.params['keyId'], 1);
    const unknown = Buffer.from(signature, 'base64url');
    unknown.writeUInt32BE(9, 1);
    assert.ok(
      testTool.errorOf(() => {
        links.verify(LINK, unknown.toString('base64url'));
      }) instanceof ProtectionKeyNotFoundError,
    );
  });

  test('[protect-t40] nothing is signed or checked before the ring is loaded', () => {
    dataProtection.attachMemory();
    const links = dataProtection.forPurpose('t');
    assert.equal(
      testTool.codeOf(() => links.sign(LINK)),
      'leyyo.protect.not-ready',
    );
    assert.equal(
      testTool.codeOf(() => {
        links.verify(LINK, 'x');
      }),
      'leyyo.protect.not-ready',
    );
  });
});

describe('blind indexes', () => {
  test('[protect-t83] a blind index is the same for the same text and purposes, apart for another text or purpose', async () => {
    await ready();
    const emails = dataProtection.forPurpose('crm').forPurpose('email');
    const index = emails.blind('ada@velo.example');
    assert.match(index, /^[A-Za-z0-9_-]{50}$/);
    assert.equal(emails.blind('ada@velo.example'), index);
    assert.notEqual(emails.blind('bob@velo.example'), index);
    assert.notEqual(
      dataProtection.forPurpose('crm').forPurpose('phone').blind('ada@velo.example'),
      index,
    );
    assert.notEqual(dataProtection.forPurpose('crm.email').blind('ada@velo.example'), index);
    // Never the text, never a signature of it.
    assert.equal(Buffer.from(index, 'base64url').includes('ada'), false);
    assert.notEqual(emails.sign('ada@velo.example').slice(-43), index.slice(-43));
    assert.ok(
      testTool.errorOf(() => emails.blind('\uD800')) instanceof ProtectedTextMalformedError,
    );
  });

  test('[protect-t84] after a rotation blindAll finds the index of the older key; a revoked key is left out', async () => {
    await ready();
    const emails = dataProtection.forPurpose('crm.email');
    const before = emails.blind('ada@velo.example');
    await keyRing.create({ activatesAt: new Date(START) });
    assert.equal(defaultId(), 2);
    const after = emails.blind('ada@velo.example');
    assert.notEqual(after, before);
    assert.deepEqual(emails.blindAll('ada@velo.example'), [after, before]);
    await keyRing.revoke(1);
    assert.deepEqual(emails.blindAll('ada@velo.example'), [emails.blind('ada@velo.example')]);
    assert.equal(emails.blindAll('ada@velo.example').includes(before), false);
  });

  test('[protect-t85] nothing is indexed before the ring is loaded', () => {
    dataProtection.attachMemory();
    const emails = dataProtection.forPurpose('crm.email');
    assert.equal(
      testTool.codeOf(() => emails.blind('a')),
      'leyyo.protect.not-ready',
    );
    assert.equal(
      testTool.codeOf(() => emails.blindAll('a')),
      'leyyo.protect.not-ready',
    );
  });
});
