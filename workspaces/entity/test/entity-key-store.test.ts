import { afterEach, beforeEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { config, settings, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { repositories } from '@leyyo/entity';
import { RecordStoreHost, recordStores } from '@leyyo/record';
import { MemoryRecordStore } from '@leyyo/record/testing';
import { dataProtection, keyRing, ProtectionHost } from '@leyyo/protect';
import { EntityKeyStore, EntityKeyStoreHost } from '@leyyo/protect-entity';

const MASTER = randomBytes(32).toString('base64');

beforeEach(() => {
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER })] });
});

afterEach(async () => {
  dataProtection.$testReset();
  repositories.$testReset();
  recordStores.$testReset();
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
});

describe('the entity key store', () => {
  test('[protect-t41] keeps the keys as records, wrapped, and reads them back', async () => {
    const memory = MemoryRecordStore.create().attach();
    await memory.connect();
    const store = new EntityKeyStore();
    dataProtection.configure({ store });
    await keyRing.refresh();
    await keyRing.create();
    const raw = [...memory.docs('protection_keys').values()].map((d) => d.value);
    const records = raw.filter((r) => typeof r['wrapped'] === 'string');
    assert.equal(records.length, 2);
    assert.equal(typeof records[0]?.['madeAt'], 'string');
    const listed = await store.list();
    assert.deepEqual(listed.map((k) => k.id).sort(), [1, 2]);
    const p = dataProtection.forPurpose('t');
    assert.equal(p.unprotect(p.protect('x')), 'x');
    await keyRing.revoke(2, 'test');
    assert.equal((await store.list()).find((k) => k.id === 2)?.revokeReason, 'test');
  });

  test('[protect-t42] a second insert of an id is refused, not thrown', async () => {
    const memory = MemoryRecordStore.create().attach();
    await memory.connect();
    const store = new EntityKeyStore({ collection: 'keys' });
    const key = {
      id: 1,
      createdAt: '2026-11-18T00:00:00.000Z',
      activatesAt: '2026-11-18T00:00:00.000Z',
      expiresAt: '2027-02-16T00:00:00.000Z',
      masterId: 'm',
      wrapped: 'w',
    };
    assert.equal(await store.insert(key), true);
    assert.equal(await store.insert({ ...key, wrapped: 'other' }), false);
    assert.equal((await store.list())[0]?.wrapped, 'w');
  });

  test('[protect-t43] the ring is loaded at bootstrap after the record stores opened', async () => {
    MemoryRecordStore.create().attach();
    dataProtection.configure({ store: new EntityKeyStore() });
    const lifecycle = testTool.lifecycle([ProtectionHost, EntityKeyStoreHost, RecordStoreHost]);
    await lifecycle.start();
    try {
      assert.equal(dataProtection.isReady, true);
      assert.equal(keyRing.keys.length, 1);
    } finally {
      await lifecycle.stop();
    }
  });

  test('[protect-t44] a key ring kept in the record store: a new key is added, an old payload still reads (site card encrypted-cookies)', async () => {
    const memory = MemoryRecordStore.create().attach();
    await memory.connect();
    // leyyo-sample-start: protect#1
    dataProtection.configure({ store: new EntityKeyStore() });
    // leyyo-sample-end
    await keyRing.refresh();
    const cookie = dataProtection.forPurpose('cookie');
    const old = cookie.protect('session-7');
    await keyRing.create();
    assert.equal(keyRing.keys.length, 2);
    assert.equal(cookie.unprotect(old), 'session-7');
    assert.equal(memory.docs('protection_keys').size, 2);
  });
});
