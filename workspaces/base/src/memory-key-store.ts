import type { ProtectionKeyChanges, ProtectionKeyStore, StoredProtectionKey } from './key-store.ts';

/**
 * A key store in memory, for tests and samples: `dataProtection.attachMemory()` makes one, and
 * `dataProtection.attach('main', new MemoryKeyStore())` shares one between rings (pods) of a test;
 * `records` shows what a real store would hold. Its keys are gone when the process ends, and with
 * them every payload protected with them.
 */
export class MemoryKeyStore implements ProtectionKeyStore {
  private readonly _keys = new Map<number, StoredProtectionKey>();

  /** The stored keys, as a store keeps them (wrapped). */
  get records(): readonly StoredProtectionKey[] {
    return [...this._keys.values()].map((k) => ({ ...k }));
  }

  /** Every stored key. */
  list(): Promise<readonly StoredProtectionKey[]> {
    return Promise.resolve(this.records);
  }

  /** Adds the key unless its id is taken. */
  insert(key: StoredProtectionKey): Promise<boolean> {
    if (this._keys.has(key.id)) {
      return Promise.resolve(false);
    }
    this._keys.set(key.id, { ...key });
    return Promise.resolve(true);
  }

  /** Changes a stored key; an unknown id changes nothing. */
  update(id: number, changes: ProtectionKeyChanges): Promise<void> {
    const found = this._keys.get(id);
    if (found !== undefined) {
      this._keys.set(id, { ...found, ...changes });
    }
    return Promise.resolve();
  }
}
