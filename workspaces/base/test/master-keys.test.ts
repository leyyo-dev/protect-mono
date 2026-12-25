import { afterEach, beforeEach, describe, onTestFinished, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import {
  config,
  DeveloperError,
  logger,
  ServiceUnavailableError,
  settings,
  testResets,
} from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import {
  dataProtection,
  keyRing,
  MasterKeyUnavailableError,
  masterKeys,
  ProtectionKeyNotFoundError,
  ProtectionKeyRevokedError,
  ProtectionKeyTamperedError,
  ProtectSettings,
  type MasterKeyProvider,
  type ProtectionKeyChanges,
  type WrappedDataKey,
} from '@leyyo/protect';
import { MemoryKeyStore } from '@leyyo/protect/testing';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const MASTER_A = randomBytes(32).toString('base64');
const START = new Date('2026-12-23T10:00:00Z').getTime();

/** The environment of the pods of a test. */
let environment: Record<string, string> = {};

/** Loads the config with the given environment. */
function useEnv(env: Record<string, string>): void {
  environment = env;
  config.$testReset();
  config.load({ sources: [testTool.source({ ...env })] });
}

/** What a writer of the key store does: removes the revocation of a key. */
async function lift(store: MemoryKeyStore, id: number): Promise<void> {
  await store.update(id, {
    revokedAt: undefined,
    revokeReason: undefined,
  } as unknown as ProtectionKeyChanges);
}

/** The value, which a test knows to be there. */
function must<T>(value: T | null | undefined): T {
  assert.ok(value !== undefined && value !== null);
  return value;
}

/**
 * A key management service in memory: one key with versions, AES-256-GCM with the binding as
 * additional data. It counts its calls, keeps the bindings it saw, and can be taken down.
 */
class FakeKms implements MasterKeyProvider {
  readonly isRemote = true;
  readonly bindings: string[] = [];
  wraps = 0;
  unwraps = 0;
  isDown = false;
  /** What `unwrap` answers instead of the data key, when set. */
  answer: Buffer | undefined;
  private readonly _versions: Buffer[] = [randomBytes(32)];

  constructor(readonly name = 'fake-kms') {}

  rotate(): void {
    this._versions.push(randomBytes(32));
  }

  owns(masterId: string): boolean {
    return masterId.startsWith(`${this.name}:v`);
  }

  wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const version =
      stayWith === undefined ? this._versions.length : Number(stayWith.split(':v')[1]);
    const masterId = `${this.name}:v${String(version)}`;
    if (this.isDown) {
      return Promise.reject(
        MasterKeyUnavailableError.about(
          { provider: this.name, masterId, operation: 'wrap' },
          Object.assign(new TypeError('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
        ),
      );
    }
    this.wraps++;
    this.bindings.push(binding);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', must(this._versions[version - 1]), nonce);
    cipher.setAAD(Buffer.from(binding));
    const body = Buffer.concat([cipher.update(key), cipher.final()]);
    return Promise.resolve({
      masterId,
      wrapped: Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64url'),
    });
  }

  unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    if (this.isDown) {
      return Promise.reject(
        new MasterKeyUnavailableError({
          provider: this.name,
          masterId: wrapped.masterId,
          operation: 'unwrap',
          reason: 'ThrottlingException',
          serviceStatus: 429,
        }),
      );
    }
    this.unwraps++;
    const master = this._versions[Number(wrapped.masterId.split(':v')[1]) - 1];
    const bytes = Buffer.from(wrapped.wrapped, 'base64url');
    if (master === undefined) {
      return Promise.resolve(undefined);
    }
    try {
      const decipher = createDecipheriv('aes-256-gcm', master, bytes.subarray(0, 12));
      decipher.setAAD(Buffer.from(binding));
      decipher.setAuthTag(bytes.subarray(bytes.length - 16));
      const key = Buffer.concat([
        decipher.update(bytes.subarray(12, bytes.length - 16)),
        decipher.final(),
      ]);
      return Promise.resolve(this.answer ?? key);
    } catch {
      return Promise.resolve(undefined);
    }
  }
}

/** A ring on a memory store whose data keys the fake service wraps. */
async function ready(
  kms = new FakeKms(),
  store = new MemoryKeyStore(),
): Promise<{ kms: FakeKms; store: MemoryKeyStore }> {
  masterKeys.use(kms);
  dataProtection.attach('main', store);
  await keyRing.refresh();
  return { kms, store };
}

/** A fresh pod on the same store and service: nothing in memory. */
async function restart(kms: FakeKms, store: MemoryKeyStore): Promise<void> {
  await testResets.$testRun();
  useEnv(environment);
  masterKeys.use(kms);
  dataProtection.attach('main', store);
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(START);
  useEnv({});
});

afterEach(async () => {
  vi.useRealTimers();
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
  logger.$testReset();
});

describe('master key providers', () => {
  test('[protect-t99] a provider wraps the data keys instead of PROTECT_MASTER_KEYS, which may then be unset', async () => {
    const { kms, store } = await ready();
    const record = must(store.records[0]);
    assert.equal(record.masterId, 'fake-kms:v1');
    assert.equal(keyRing.defaultKey?.masterId, 'fake-kms:v1');
    assert.equal(masterKeys.wrapping, kms);
    assert.deepEqual(
      masterKeys.providers.map((p) => p.name),
      ['fake-kms', 'env'],
    );
    assert.equal(
      kms.bindings[0],
      `leyyo.protect.key.v1|1|${record.createdAt}|${record.activatesAt}|${record.expiresAt}`,
      'the provider is given the binding of the key',
    );
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    await restart(kms, store);
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(store.records.length, 1);
  });

  test('[protect-t100] the keys move from PROTECT_MASTER_KEYS to a provider with rewrap; then the master keys go', async () => {
    useEnv({ PROTECT_MASTER_KEYS: MASTER_A });
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    await keyRing.refresh();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    const envId = store.records[0]?.masterId;
    // The provider is set, the master keys stay: old keys still unwrap, new ones go to the service.
    const kms = new FakeKms();
    await restart(kms, store);
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(store.records[0]?.masterId, envId);
    assert.equal(await keyRing.rewrap(), 1);
    assert.equal(store.records[0]?.masterId, 'fake-kms:v1');
    assert.equal(await keyRing.rewrap(), 0);
    // Without the master keys the ring still loads.
    useEnv({});
    await restart(kms, store);
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(store.records.length, 1);
  });

  test('[protect-t101] after a rotation in the service older versions still unwrap, new keys take the new version, rewrap moves the rest', async () => {
    const { kms, store } = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    kms.rotate();
    await keyRing.create({ activatesAt: new Date() });
    assert.deepEqual(
      store.records.map((r) => r.masterId),
      ['fake-kms:v1', 'fake-kms:v2'],
    );
    await restart(kms, store);
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x', 'the version of the record unwraps');
    assert.equal(await keyRing.rewrap(), 1);
    assert.deepEqual(
      store.records.map((r) => r.masterId),
      ['fake-kms:v2', 'fake-kms:v2'],
    );
    assert.equal(p.unprotect(payload), 'x');
  });

  test('[protect-t102] a revocation is sealed by the provider under the same wrapping key; a lifted one is tampered', async () => {
    const { kms, store } = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    const before = must(store.records[0]);
    kms.rotate();
    await keyRing.revoke(1, 'leaked');
    assert.equal(store.records[0]?.masterId, 'fake-kms:v1', 'a revocation does not move the key');
    assert.notEqual(must(store.records[0]).wrapped, before.wrapped);
    assert.ok(kms.bindings.some((b) => b.endsWith(`|${before.expiresAt}|revoked`)));
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyRevokedError);
    // revokedAt removed by a writer of the store: the wrapping of the service still says revoked.
    const next = must(store.records[1]);
    await lift(store, 1);
    await restart(kms, store);
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyTamperedError);
    // The record of before the revocation put back: the id in PROTECT_REVOKED_KEYS refuses it.
    const rolledBack = new MemoryKeyStore();
    await rolledBack.insert(before);
    await rolledBack.insert(next);
    useEnv({ PROTECT_REVOKED_KEYS: '1' });
    await restart(kms, rolledBack);
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyTamperedError);
  });

  test('[protect-t103] an unwrapped key is kept in memory: the service is asked again after half of unwrapCacheMs, or for a changed record', async () => {
    const { kms, store } = await ready();
    assert.equal(kms.unwraps, 0, 'a key this pod wrapped is not unwrapped');
    await restart(kms, store);
    await keyRing.refresh();
    assert.equal(kms.unwraps, 1, 'a fresh pod asks once per key');
    vi.setSystemTime(START + 11 * HOUR);
    await keyRing.refresh();
    await keyRing.load();
    assert.equal(kms.unwraps, 1, 'not within half of the time');
    vi.setSystemTime(START + 12 * HOUR);
    await keyRing.refresh();
    assert.equal(kms.unwraps, 2, 'again after half of it');
    await keyRing.refresh();
    assert.equal(kms.unwraps, 2);
    // The record changed in the store: what is kept is for another wrapping.
    const record = must(store.records[0]);
    await store.update(1, { wrapped: `${record.wrapped.slice(0, -2)}AA` });
    const lines = logger.$testCapture();
    assert.equal(
      await testTool.rejectionCodeOf(keyRing.load()),
      'leyyo.protect.master-key-mismatch',
    );
    assert.equal(kms.unwraps, 4, 'both bindings were tried for the changed record');
    assert.ok(lines.some((l) => l.message.includes('cannot be unwrapped')));
  });

  test('[protect-t104] an unreachable service fails the load with MasterKeyUnavailableError; the ring keeps its keys for unwrapCacheMs, makes none, and never uses another key', async () => {
    useEnv({ PROTECT_MASTER_KEYS: MASTER_A });
    const { kms, store } = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    await restart(kms, store);
    await keyRing.refresh();
    kms.isDown = true;
    vi.setSystemTime(START + 13 * HOUR);
    const error = await testTool.rejectionOf(keyRing.refresh());
    assert.ok(error instanceof MasterKeyUnavailableError);
    assert.ok(error instanceof ServiceUnavailableError);
    assert.deepEqual(
      { ...error.params },
      {
        provider: 'fake-kms',
        masterId: 'fake-kms:v1',
        operation: 'unwrap',
        reason: 'ThrottlingException',
        serviceStatus: 429,
        $status: 503,
      },
    );
    assert.equal(p.unprotect(payload), 'x', 'the ring keeps what it held');
    assert.equal(p.unprotect(p.protect('y')), 'y');
    assert.equal(store.records.length, 1, 'no key under the master keys of the configuration');
    // A fresh pod does not start, and makes no key either.
    await restart(kms, store);
    assert.ok((await testTool.rejectionOf(keyRing.refresh())) instanceof MasterKeyUnavailableError);
    assert.equal(keyRing.isLoaded, false);
    assert.equal(store.records.length, 1);
    assert.notEqual(
      testTool.errorOf(() => p.unprotect(payload)),
      undefined,
      'nothing is read',
    );
  });

  test('[protect-t105] a key the service has not unwrapped again within unwrapCacheMs is not used; it is back when the service is', async () => {
    const { kms, store } = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    kms.isDown = true;
    const lines = logger.$testCapture();
    vi.setSystemTime(START + DAY - 1);
    await testTool.rejectionOf(keyRing.load());
    assert.equal(p.unprotect(payload), 'x');
    vi.setSystemTime(START + DAY);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyNotFoundError);
    assert.ok(testTool.errorOf(() => p.protect('y')) instanceof ProtectionKeyNotFoundError);
    assert.deepEqual(p.blindAll('x'), []);
    assert.equal(keyRing.defaultKey, undefined);
    assert.equal(lines.filter((l) => l.message.includes('are not used')).length, 1);
    assert.equal(store.records.length, 1);
    kms.isDown = false;
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(store.records.length, 1, 'the same key, none made meanwhile');
    // The time is a setting, and holds at least two refreshes.
    settings.load();
    settings.$testSet(ProtectSettings, { unwrapCacheMs: 2 * HOUR - 1 });
    const invalid = (await testTool.rejectionOf(keyRing.load())) as DeveloperError;
    assert.equal(invalid.code, 'leyyo.protect.invalid-settings');
    assert.deepEqual(invalid.params['problems'], ['refreshMs is at most half of unwrapCacheMs']);
  });

  test('[protect-t106] a key is revoked while the service is down: revokedAt alone revokes, and rewrap seals it later', async () => {
    const { kms, store } = await ready();
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    kms.isDown = true;
    const lines = logger.$testCapture();
    // The revocation is written; the key that replaces it cannot be made yet.
    assert.ok((await testTool.rejectionOf(keyRing.revoke(1))) instanceof MasterKeyUnavailableError);
    assert.notEqual(store.records[0]?.revokedAt, undefined);
    assert.ok(lines.some((l) => l.message.includes('is not sealed')));
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyRevokedError);
    assert.equal(store.records.length, 1);
    kms.isDown = false;
    await keyRing.refresh();
    assert.equal(store.records.length, 2);
    assert.equal(await keyRing.rewrap(), 1);
    assert.ok(
      kms.bindings.at(-2)?.endsWith('|revoked') === true ||
        kms.bindings.at(-1)?.endsWith('|revoked') === true,
    );
    await lift(store, 1);
    await restart(kms, store);
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
  });

  test('[protect-t148] a provider that never answers fails the load after 30 seconds, and the next load works', async () => {
    const kms = new FakeKms();
    const { store } = await ready(kms);
    await restart(kms, store);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    onTestFinished(() => {
      vi.useRealTimers();
    });
    vi.spyOn(kms, 'unwrap').mockReturnValueOnce(new Promise(() => undefined));
    const failed = assert.rejects(keyRing.refresh(), (e: unknown) => {
      assert.ok(e instanceof MasterKeyUnavailableError);
      assert.equal(e.params['reason'], 'timeout');
      return true;
    });
    // A call that waits for the first one is not held longer.
    const waiting = keyRing.refresh();
    await vi.advanceTimersByTimeAsync(30_000);
    await failed;
    await waiting;
    assert.equal(keyRing.keys.length, 1);
  });

  test('[protect-t107] one provider wraps; an unwrap-only one still unwraps; a record no provider owns, or an answer that is no key, is left out', async () => {
    const old = new FakeKms('old-kms');
    const { store } = await ready(old);
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    await testResets.$testRun();
    useEnv({});
    const kms = new FakeKms();
    masterKeys.use(kms);
    masterKeys.use(old, { isUnwrapOnly: true });
    assert.equal(
      testTool.codeOf(() => {
        masterKeys.use(new FakeKms('third'));
      }),
      'leyyo.protect.master-keys-set',
    );
    assert.equal(
      testTool.codeOf(() => {
        masterKeys.use(new FakeKms('old-kms'), { isUnwrapOnly: true });
      }),
      'leyyo.protect.master-keys-set',
    );
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(p.unprotect(payload), 'x');
    assert.equal(await keyRing.rewrap(), 1);
    assert.equal(store.records[0]?.masterId, 'fake-kms:v1');
    // A second key, so the load goes on without the first.
    await keyRing.create({ activatesAt: new Date() });
    await store.update(1, { masterId: 'another-kms:v1' });
    await restart(kms, store);
    const lines = logger.$testCapture();
    await keyRing.load();
    assert.deepEqual(
      keyRing.keys.map((k) => k.id),
      [2],
    );
    assert.ok(lines.some((l) => l.message.includes('not configured')));
    // An answer of the service that is not 256 bits is no data key.
    kms.answer = randomBytes(16);
    await restart(kms, store);
    assert.equal(
      await testTool.rejectionCodeOf(keyRing.load()),
      'leyyo.protect.master-key-mismatch',
    );
  });

  test('[protect-t108] MasterKeyUnavailableError.about keeps the name and a status of what the service threw, nothing else', () => {
    const secret = randomBytes(32).toString('base64');
    const use = { provider: 'p', masterId: 'p:k', operation: 'wrap' } as const;
    const thrown = Object.assign(new TypeError(`request failed: {"plaintext":"${secret}"}`), {
      name: 'ThrottlingException',
      $metadata: { httpStatusCode: 400 },
      request: { body: secret },
    });
    const error = MasterKeyUnavailableError.about(use, thrown);
    assert.deepEqual(
      { ...error.params },
      { ...use, reason: 'ThrottlingException', serviceStatus: 400, $status: 503 },
    );
    assert.equal(JSON.stringify(error.toJSON()).includes(secret), false);
    assert.equal(error.$causes.length, 0);
    assert.equal(error.message, 'The master key p:k of p cannot wrap a data key now');
    assert.deepEqual(
      { ...MasterKeyUnavailableError.about(use, { code: 14 }).params },
      { ...use, reason: 'object', serviceStatus: 14, $status: 503 },
    );
    assert.deepEqual(
      { ...MasterKeyUnavailableError.about(use, 'down').params },
      {
        ...use,
        reason: 'string',
        $status: 503,
      },
    );
    assert.equal(MasterKeyUnavailableError.about(use, error), error);
    const mistake = new DeveloperError('test.mistake', 'A mistake of the setup');
    assert.equal(MasterKeyUnavailableError.about(use, mistake), mistake);
  });
});
