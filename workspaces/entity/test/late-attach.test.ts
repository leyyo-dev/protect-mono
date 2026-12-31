import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import {
  config,
  Injectable,
  logger,
  OnBootstrap,
  ServiceUnavailableError,
  settings,
  tasks,
  testResets,
} from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { entitySchema, EntitySchemaHost, repositories } from '@leyyo/entity';
import { dataProtection, keyRing, ProtectionHost } from '@leyyo/protect';
import { EntityKeyStoreHost, ProtectEntity } from '@leyyo/protect-entity';
import { RecordStoreHost, recordStores } from '@leyyo/record';
import { MemoryRecordStore } from '@leyyo/record/testing';

const MASTER = randomBytes(32).toString('base64');

/** Loads the config of a test with the master key and the given keys. */
function load(keys: Record<string, string> = {}): void {
  config.load({ sources: [testTool.source({ PROTECT_MASTER_KEYS: MASTER, ...keys })] });
}

/** What the application does in a bootstrap hook between the host of the collections and the ring. */
const steps: { bootstrap: () => void } = { bootstrap: () => undefined };

@Injectable()
class AppSetup {
  @OnBootstrap({ after: [EntityKeyStoreHost], before: [ProtectionHost] })
  bootstrap(): void {
    steps.bootstrap();
  }
}

const HOSTS = [RecordStoreHost, EntitySchemaHost, EntityKeyStoreHost, ProtectionHost, AppSetup];

afterEach(async () => {
  vi.restoreAllMocks();
  steps.bootstrap = () => undefined;
  tasks.$testReset();
  dataProtection.$testReset();
  repositories.$testReset();
  recordStores.$testReset();
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
});

describe('entity key stores attached after the host ordered the bootstrap (record-39)', () => {
  test('[protect-t144] a key store attached in a bootstrap hook after the host gets its collection before the ring loads from it, and none where the start makes no schema', async () => {
    for (const isOnStart of [true, false]) {
      load({ ENTITY_SCHEMA_ON_START: String(isOnStart) });
      const memory = MemoryRecordStore.create().attach();
      steps.bootstrap = () => {
        ProtectEntity.create().configure({ store: 'main' }).attach();
      };
      // What reached the store, in its order: every collection object shares one prototype.
      const calls: string[] = [];
      const shared = Object.getPrototypeOf(
        memory.collection('leyyo_entity_protection_keys'),
      ) as ReturnType<typeof memory.collection>;
      for (const member of ['ensureCollection', 'find'] as const) {
        const real = Reflect.get(shared, member) as (...args: unknown[]) => Promise<never>;
        vi.spyOn(shared, member).mockImplementation(function (this: unknown, ...args: unknown[]) {
          calls.push(member);
          return real.apply(this, args);
        });
      }
      const lifecycle = testTool.lifecycle(HOSTS);
      await lifecycle.start();
      try {
        // The first read of the ring, and whether the collection was made before it.
        const before = calls.slice(0, calls.indexOf('find'));
        assert.equal(before.includes('ensureCollection'), isOnStart, calls.join());
        assert.equal(keyRing.keys.length, 1);
      } finally {
        await lifecycle.stop();
      }
      vi.restoreAllMocks();
      dataProtection.$testReset();
      repositories.$testReset();
      recordStores.$testReset();
      await testResets.$testRun();
      config.$testReset();
    }
  });

  test('[protect-t145] a key store attached while the application runs gets its collection at once and a read waits for it; one that cannot be made is logged as an error, the attach does not throw and the next read tries the store', async () => {
    load();
    const memory = MemoryRecordStore.create().attach();
    dataProtection.attachMemory();
    const lifecycle = testTool.lifecycle(HOSTS);
    await lifecycle.start();
    const lines = logger.$testCapture();
    try {
      const gate = Promise.withResolvers<undefined>();
      const apply = entitySchema.apply.bind(entitySchema);
      const spy = vi.spyOn(entitySchema, 'apply').mockImplementation(async (options) => {
        await gate.promise;
        return apply(options);
      });
      const store = ProtectEntity.create('audit').configure({ store: 'main' }).attach();
      const reading = store.list().then((keys) => {
        assert.equal(memory.native.has('leyyo_entity_protection_keys'), true);
        return keys;
      });
      await testTool.until(() => spy.mock.calls.length === 1);
      gate.resolve(undefined);
      assert.deepEqual(await reading, []);

      spy.mockRejectedValue(new ServiceUnavailableError({ store: 'main' }));
      const down = ProtectEntity.create('ledger').configure({ store: 'main' }).attach();
      assert.ok((await testTool.rejectionOf(down.list())) instanceof ServiceUnavailableError);
      await testTool.until(() =>
        lines.some(
          (l) => l.message === 'an entity key store attached after the start could not be prepared',
        ),
      );
      assert.deepEqual(await down.list(), []);
    } finally {
      await lifecycle.stop();
    }
  });
});
