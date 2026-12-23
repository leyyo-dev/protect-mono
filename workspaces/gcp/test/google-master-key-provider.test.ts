import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { config, logger, settings, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import {
  dataProtection,
  keyRing,
  MasterKeyUnavailableError,
  masterKeys,
  ProtectionKeyRevokedError,
  ProtectionKeyTamperedError,
  type ProtectionKeyChanges,
} from '@leyyo/protect';
import { MemoryKeyStore } from '@leyyo/protect/testing';
import { GoogleMasterKeyProvider, type GoogleMasterKeyProviderOptions } from '@leyyo/protect-gcp';

const KEY = 'projects/shop/locations/europe-west1/keyRings/app/cryptoKeys/protect';

/** What the fake reads of a request of `encrypt` or `decrypt`. */
interface CryptoRequest {
  readonly name?: string | null;
  readonly plaintext?: Uint8Array | string | null;
  readonly ciphertext?: Uint8Array | string | null;
  readonly additionalAuthenticatedData?: Uint8Array | string | null;
}

/**
 * Cloud KMS in memory, as far as `encrypt` and `decrypt` of a symmetric key go: a key has
 * versions, `encrypt` uses the primary (newest) one and names it, `decrypt` finds the version in
 * the ciphertext, and the additional authenticated data is that of the AES-256-GCM. It fails with
 * the gRPC status codes of the service.
 */
class FakeCloudKms {
  readonly asked: { readonly call: string; readonly request: CryptoRequest }[] = [];
  /** The gRPC code every call fails with, when set. */
  failure: number | undefined;
  private readonly _keys = new Map<string, Buffer[]>();

  readonly client = {
    encrypt: (request: CryptoRequest) => Promise.resolve().then(() => this._encrypt(request)),
    decrypt: (request: CryptoRequest) => Promise.resolve().then(() => this._decrypt(request)),
  } as unknown as GoogleMasterKeyProviderOptions['client'];

  create(name: string): this {
    this._keys.set(name, [randomBytes(32)]);
    return this;
  }

  rotate(name: string): void {
    this._keys.get(name)?.push(randomBytes(32));
  }

  private _encrypt(request: CryptoRequest): unknown[] {
    this.asked.push({ call: 'encrypt', request });
    const versions = this._versionsOf(request.name);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', must(versions.at(-1)), nonce);
    cipher.setAAD(Buffer.from(request.additionalAuthenticatedData as Uint8Array));
    const body = Buffer.concat([cipher.update(request.plaintext as Uint8Array), cipher.final()]);
    return [
      {
        name: `${request.name ?? ''}/cryptoKeyVersions/${String(versions.length)}`,
        ciphertext: new Uint8Array(
          Buffer.concat([Buffer.from([versions.length]), nonce, body, cipher.getAuthTag()]),
        ),
      },
    ];
  }

  private _decrypt(request: CryptoRequest): unknown[] {
    this.asked.push({ call: 'decrypt', request });
    const versions = this._versionsOf(request.name);
    const blob = Buffer.from(request.ciphertext as Uint8Array);
    const key = versions[(blob[0] ?? 0) - 1];
    try {
      assert.ok(key !== undefined && blob.length > 29);
      const decipher = createDecipheriv('aes-256-gcm', key, blob.subarray(1, 13));
      decipher.setAAD(Buffer.from(request.additionalAuthenticatedData as Uint8Array));
      decipher.setAuthTag(blob.subarray(blob.length - 16));
      // The client gives bytes as base64 text when it is told to; the provider reads both.
      return [
        {
          plaintext: Buffer.concat([
            decipher.update(blob.subarray(13, blob.length - 16)),
            decipher.final(),
          ]).toString('base64'),
        },
      ];
    } catch {
      throw this._error(3);
    }
  }

  private _versionsOf(name: string | null | undefined): Buffer[] {
    if (this.failure !== undefined) {
      throw this._error(this.failure);
    }
    const versions = this._keys.get(name ?? '');
    if (versions === undefined) {
      throw this._error(5);
    }
    return versions;
  }

  private _error(code: number): Error {
    return Object.assign(new TypeError(`grpc ${String(code)}`), { code });
  }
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

afterEach(async () => {
  await testResets.$testRun();
  config.$testReset();
  settings.$testReset();
  logger.$testReset();
});

describe('GoogleMasterKeyProvider', () => {
  test('[protect-t110] Google Cloud KMS wraps and unwraps the data keys of the ring, bound by the additional authenticated data (a fake of the client: no emulator, no account)', async () => {
    const kms = new FakeCloudKms().create(KEY);
    const provider = new GoogleMasterKeyProvider({ client: kms.client, key: KEY });
    assert.equal(provider.name, 'gcp-kms');
    assert.equal(provider.owns(`gcp-kms:${KEY}/cryptoKeyVersions/1`), true);
    assert.equal(provider.owns(`gcp-kms:${KEY}-2/cryptoKeyVersions/1`), false);
    assert.equal(provider.owns(`gcp-kms:${KEY}`), false);

    const dataKey = randomBytes(32);
    const wrapped = await provider.wrap(dataKey, 'binding-1');
    assert.equal(wrapped.masterId, `gcp-kms:${KEY}/cryptoKeyVersions/1`);
    const encrypt = must(kms.asked[0]).request;
    assert.equal(encrypt.name, KEY);
    assert.equal(Buffer.from(must(encrypt.additionalAuthenticatedData)).toString(), 'binding-1');
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(kms.asked[1]?.request.name, KEY, 'decrypt names the key, not the version');
    assert.equal(await provider.unwrap(wrapped, 'binding-1|revoked'), undefined);
    assert.equal(
      await provider.unwrap({ ...wrapped, wrapped: `${wrapped.wrapped.slice(0, -3)}AAA` }, 'b'),
      undefined,
    );
    // After a rotation the primary version wraps and the older one still unwraps.
    kms.rotate(KEY);
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(
      (await provider.wrap(dataKey, 'b')).masterId,
      `gcp-kms:${KEY}/cryptoKeyVersions/2`,
    );
    assert.equal(
      (await provider.wrap(dataKey, 'b', wrapped.masterId)).masterId,
      `gcp-kms:${KEY}/cryptoKeyVersions/2`,
      'Cloud KMS wraps with the primary version only',
    );

    // UNAVAILABLE, PERMISSION_DENIED, FAILED_PRECONDITION (a disabled version), NOT_FOUND.
    for (const failure of [14, 7, 9, 5]) {
      kms.failure = failure;
      for (const work of [provider.wrap(dataKey, 'b'), provider.unwrap(wrapped, 'binding-1')]) {
        const error = await testTool.rejectionOf(work);
        assert.ok(error instanceof MasterKeyUnavailableError);
        assert.equal(error.params['serviceStatus'], failure);
        assert.equal(error.$causes.length, 0);
        assert.equal(JSON.stringify(error.toJSON()).includes(dataKey.toString('base64')), false);
      }
    }
    kms.failure = undefined;

    for (const key of [`${KEY}/cryptoKeyVersions/1`, 'protect', `${KEY}${'x'.repeat(200)}`]) {
      assert.equal(
        testTool.codeOf(() => new GoogleMasterKeyProvider({ client: kms.client, key })),
        'leyyo.protect.gcp.invalid-key',
      );
    }

    // The key ring on it, without PROTECT_MASTER_KEYS.
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(store.records[0]?.masterId, `gcp-kms:${KEY}/cryptoKeyVersions/2`);
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    kms.rotate(KEY);
    assert.equal(await keyRing.rewrap(), 1);
    assert.equal(must(store.records[0]).masterId, `gcp-kms:${KEY}/cryptoKeyVersions/3`);
    await keyRing.revoke(1);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyRevokedError);
    await lift(store, 1);
    await testResets.$testRun();
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyTamperedError);
    assert.equal(p.unprotect(p.protect('y')), 'y');
  });
});
