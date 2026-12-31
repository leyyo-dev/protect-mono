import { afterEach, beforeAll, beforeEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { config, settings, tasks, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { entitySchema, EntitySchemaHost, repositories } from '@leyyo/entity';
import { RecordStoreHost, recordStores } from '@leyyo/record';
import { MemoryRecordStore } from '@leyyo/record/testing';
import { dataProtection, keyRing, ProtectionHost } from '@leyyo/protect';
import { EntityKeyStoreHost, ProtectEntity, ProtectionKey } from '@leyyo/protect-entity';
import type { EntityKeyStore as EntityKeyStoreOfSource } from '../src/entity-key-store.ts';

// `EntityKeyStore` is internal: its tests run on the sources only (see CONTRIBUTING.md). Under `dist` a
// static import would load a second copy of the package beside the built one.
const IS_DIST = process.env['LEYYO_TEST_MODE'] === 'dist';
let EntityKeyStore: typeof EntityKeyStoreOfSource;

beforeAll(async () => {
  if (!IS_DIST) {
    ({ EntityKeyStore } = await import('../src/entity-key-store.ts'));
  }
});

const MASTER = randomBytes(32).toString('base64');

beforeEach(() => {
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER })] });
});

afterEach(async () => {
  vi.restoreAllMocks();
  tasks.$testReset();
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
    const store = ProtectEntity.create().configure({ store: 'main' }).attach();
    await keyRing.refresh();
    await keyRing.create();
    const raw = [...memory.docs('leyyo_entity_protection_keys').values()].map((d) => d.value);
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

  test.skipIf(IS_DIST)(
    '[protect-t42] a second insert of an id is refused, not thrown',
    async () => {
      const memory = MemoryRecordStore.create().attach();
      await memory.connect();
      const store = new EntityKeyStore({ store: 'main', collection: 'keys' });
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
    },
  );

  test.skipIf(IS_DIST)(
    '[protect-t67] lists every key, past one page, in the order of their ids whatever order they were stored in',
    async () => {
      const memory = MemoryRecordStore.create().attach();
      await memory.connect();
      const store = new EntityKeyStore({ store: 'main', collection: 'keys' });
      const ids = Array.from({ length: 150 }, (_, index) => index + 1);
      // Stored out of order: the evens downwards, then the odds.
      const stored = [
        ...ids.filter((i) => i % 2 === 0).reverse(),
        ...ids.filter((i) => i % 2 === 1),
      ];
      for (const id of stored) {
        await store.insert({
          id,
          createdAt: '2026-11-18T00:00:00.000Z',
          activatesAt: '2026-11-18T00:00:00.000Z',
          expiresAt: '2027-02-16T00:00:00.000Z',
          masterId: 'm',
          wrapped: `w${String(id)}`,
        });
      }
      assert.deepEqual(
        (await store.list()).map((k) => k.id),
        ids,
      );
    },
  );

  test.skipIf(IS_DIST)(
    '[protect-t133] lists every key that is left when a key of a page it read is removed before the next page',
    async () => {
      const memory = MemoryRecordStore.create().attach();
      await memory.connect();
      const store = new EntityKeyStore({ store: 'main', collection: 'keys' });
      const ids = Array.from({ length: 150 }, (_, index) => index + 1);
      for (const id of ids) {
        await store.insert({
          id,
          createdAt: '2026-11-18T00:00:00.000Z',
          activatesAt: '2026-11-18T00:00:00.000Z',
          expiresAt: '2027-02-16T00:00:00.000Z',
          masterId: 'm',
          wrapped: `w${String(id)}`,
        });
      }
      const repo = repositories.find(ProtectionKey);
      assert.ok(repo !== undefined);
      const list = repo.list.bind(repo);
      let reads = 0;
      repo.list = async (request, window) => {
        const page = await list(request, window);
        if (++reads === 1) {
          // Someone removes a key record of the first page in the database meanwhile.
          await repo.remove(1);
        }
        return page;
      };
      const listed = (await store.list()).map((k) => k.id);
      assert.equal(reads, 2);
      // With an offset the second page would start one key late and pass key 101.
      assert.deepEqual(listed.slice(1), ids.slice(1));
    },
  );

  test('[protect-t43] the ring is loaded at bootstrap after the record stores opened', async () => {
    MemoryRecordStore.create().attach();
    ProtectEntity.create().configure({ store: 'main' }).attach();
    const lifecycle = testTool.lifecycle([ProtectionHost, EntityKeyStoreHost, RecordStoreHost]);
    await lifecycle.start();
    try {
      assert.equal(dataProtection.isReady, true);
      assert.equal(keyRing.keys.length, 1);
    } finally {
      await lifecycle.stop();
    }
  });

  test('[protect-t64] the setup makes the repository of the keys, so the schema plans leyyo_entity_protection_keys before the ring loads', () => {
    MemoryRecordStore.create().attach();
    ProtectEntity.create().configure({ store: 'main' }).attach();
    const plan = entitySchema.plan();
    assert.ok(
      plan.some((c) => c.store === 'main' && c.collection === 'leyyo_entity_protection_keys'),
    );
  });

  test('[protect-t65] a run of entity.schema makes leyyo_entity_protection_keys before ProtectionHost loads the ring', async () => {
    const memory = MemoryRecordStore.create().attach();
    ProtectEntity.create().configure({ store: 'main' }).attach();
    const made: boolean[] = [];
    const refresh = keyRing.refresh.bind(keyRing);
    vi.spyOn(keyRing, 'refresh').mockImplementation(() => {
      made.push(memory.native.has('leyyo_entity_protection_keys'));
      return refresh();
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    tasks.$testRequest('entity.schema', []);
    await testTool
      .lifecycle([ProtectionHost, EntityKeyStoreHost, EntitySchemaHost, RecordStoreHost])
      .start();
    assert.deepEqual(made, [true]);
  });

  test('[protect-t44] a key ring kept in the record store: a new key is added, an old payload still reads (site card encrypted-cookies)', async () => {
    const memory = MemoryRecordStore.create().attach();
    await memory.connect();
    // leyyo-sample-start: protect#1
    ProtectEntity.create().configure({ store: 'main' }).attach();
    // leyyo-sample-end
    await keyRing.refresh();
    const cookie = dataProtection.forPurpose('cookie');
    const old = cookie.protect('session-7');
    await keyRing.create();
    assert.equal(keyRing.keys.length, 2);
    assert.equal(cookie.unprotect(old), 'session-7');
    assert.equal(memory.docs('leyyo_entity_protection_keys').size, 2);
  });

  test('[protect-t62] the setup is configured once, before it attaches, and a name is attached once', () => {
    assert.equal(
      testTool.codeOf(() => ProtectEntity.create().attach()),
      'leyyo.protect.entity.not-configured',
    );
    const setup = ProtectEntity.create().configure({ store: 'main' });
    assert.equal(
      testTool.codeOf(() => setup.configure({ store: 'main' })),
      'leyyo.protect.entity.configured',
    );
    setup.attach();
    assert.equal(dataProtection.isConfigured, true);
    assert.equal(
      testTool.codeOf(() => ProtectEntity.create().configure({ store: 'main' }).attach()),
      'leyyo.protect.name-taken',
    );
  });
});
