import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  constants,
  createCipheriv,
  generateKeyPairSync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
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
import { AzureMasterKeyProvider, type AzureKeyCryptography } from '@leyyo/protect-azure';

const KEY = 'https://shop.vault.azure.net/keys/protect';

/** An RSA key pair of one key version. */
interface KeyVersion {
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
}

/**
 * Key Vault in memory, as far as `wrapKey`, `unwrapKey`, `sign` and `verify` of an RSA key go:
 * real RSA-OAEP-256 and RSA-PSS on key pairs made here, a key with versions, a client per key or
 * key version that names the version it used (`keyID`). Its `sign` hashes the given digest once
 * more (Node signs no ready digest); `verify` does the same, so the two agree as PS256 does.
 */
class FakeKeyVault {
  readonly calls: string[] = [];
  /** The status every call fails with, when set. */
  failure: number | undefined;
  private readonly _versions: KeyVersion[] = [];

  constructor() {
    this.rotate();
  }

  /** The public key of the newest version: what anyone may have. */
  get publicKey(): KeyObject {
    return must(this._versions.at(-1)).publicKey;
  }

  rotate(): void {
    this._versions.push(generateKeyPairSync('rsa', { modulusLength: 2048 }));
  }

  readonly cryptography = (keyId: string): AzureKeyCryptography => {
    const asked = keyId.startsWith(`${KEY}/`) ? Number(keyId.slice(KEY.length + 2)) : undefined;
    const use = <T>(call: string, work: (version: KeyVersion, keyID: string) => T): Promise<T> =>
      Promise.resolve().then(() => {
        this.calls.push(`${call} ${keyId}`);
        if (this.failure !== undefined) {
          throw Object.assign(new TypeError('failed'), {
            name: 'RestError',
            statusCode: this.failure,
          });
        }
        const number = asked ?? this._versions.length;
        const version = this._versions[number - 1];
        if (keyId !== KEY && asked === undefined) {
          throw Object.assign(new TypeError('KeyNotFound'), { name: 'RestError', statusCode: 404 });
        }
        assert.ok(version !== undefined);
        return work(version, `${KEY}/v${String(number)}`);
      });
    const oaep = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
    const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
    return {
      wrapKey: (algorithm, key) =>
        use('wrapKey', (v, keyID) => ({
          algorithm,
          keyID,
          result: new Uint8Array(publicEncrypt({ key: v.publicKey, ...oaep }, key)),
        })),
      unwrapKey: (algorithm, encryptedKey) =>
        use('unwrapKey', (v, keyID) => ({
          algorithm,
          keyID,
          result: new Uint8Array(privateDecrypt({ key: v.privateKey, ...oaep }, encryptedKey)),
        })),
      sign: (algorithm, digest) =>
        use('sign', (v, keyID) => ({
          algorithm,
          keyID,
          result: new Uint8Array(sign('sha256', digest, { key: v.privateKey, ...pss })),
        })),
      verify: (_algorithm, digest, signature) =>
        use('verify', (v, keyID) => ({
          keyID,
          result: verify('sha256', digest, { key: v.publicKey, ...pss }, signature),
        })),
    };
  };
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

describe('AzureMasterKeyProvider', () => {
  test('[protect-t111] Azure Key Vault wraps the data keys of the ring with an RSA key and signs their binding; a wrapping made with the public key alone is refused (a fake of the client: no emulator, no account)', async () => {
    const vault = new FakeKeyVault();
    const provider = new AzureMasterKeyProvider({ cryptography: vault.cryptography, key: KEY });
    assert.equal(provider.name, 'azure-key-vault');
    assert.equal(provider.owns(`azure-key-vault:${KEY}/v1`), true);
    assert.equal(provider.owns(`azure-key-vault:${KEY}-2/v1`), false);

    const dataKey = randomBytes(32);
    const wrapped = await provider.wrap(dataKey, 'binding-1');
    assert.equal(wrapped.masterId, `azure-key-vault:${KEY}/v1`);
    assert.match(wrapped.wrapped, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    assert.ok(wrapped.wrapped.length <= 2000);
    assert.deepEqual(vault.calls, [`wrapKey ${KEY}`, `sign ${KEY}/v1`]);
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.deepEqual(vault.calls.slice(2), [`verify ${KEY}/v1`, `unwrapKey ${KEY}/v1`]);

    // Another binding: the signature does not hold, and nothing is unwrapped.
    assert.equal(await provider.unwrap(wrapped, 'binding-1|revoked'), undefined);
    assert.equal(vault.calls.at(-1), `verify ${KEY}/v1`);
    assert.equal(await provider.unwrap({ ...wrapped, wrapped: 'not.a-wrapping' }, 'b'), undefined);

    // Whoever has the public key wraps a key of their own, but cannot sign it; the signature of
    // another wrapping does not fit either.
    const inner = randomBytes(32);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', inner, nonce);
    cipher.setAAD(Buffer.from('binding-1'));
    const sealed = Buffer.concat([
      nonce,
      cipher.update(randomBytes(32)),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    const outer = publicEncrypt(
      { key: vault.publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      inner,
    );
    const forged = [outer, sealed, Buffer.from(wrapped.wrapped.split('.')[2] ?? '', 'base64url')]
      .map((b) => b.toString('base64url'))
      .join('.');
    assert.equal(await provider.unwrap({ ...wrapped, wrapped: forged }, 'binding-1'), undefined);

    // After a rotation the newest version wraps, the version of a record unwraps it, and a
    // sealed revocation stays with its version.
    vault.rotate();
    assert.equal((await provider.wrap(dataKey, 'b')).masterId, `azure-key-vault:${KEY}/v2`);
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(
      (await provider.wrap(dataKey, 'b', wrapped.masterId)).masterId,
      `azure-key-vault:${KEY}/v1`,
    );
    assert.equal(
      await provider.unwrap({ ...wrapped, masterId: `azure-key-vault:${KEY}/v2` }, 'binding-1'),
      undefined,
      'the signature names its key version',
    );

    for (const failure of [503, 429, 403]) {
      vault.failure = failure;
      for (const work of [provider.wrap(dataKey, 'b'), provider.unwrap(wrapped, 'binding-1')]) {
        const error = await testTool.rejectionOf(work);
        assert.ok(error instanceof MasterKeyUnavailableError);
        assert.equal(error.params['reason'], 'RestError');
        assert.equal(error.params['serviceStatus'], failure);
        assert.equal(error.$causes.length, 0);
        assert.equal(JSON.stringify(error.toJSON()).includes(dataKey.toString('base64')), false);
      }
    }
    vault.failure = undefined;

    for (const key of [
      `${KEY}/0123456789abcdef`,
      'protect',
      'http://shop.vault.azure.net/keys/p',
    ]) {
      assert.equal(
        testTool.codeOf(
          () => new AzureMasterKeyProvider({ cryptography: vault.cryptography, key }),
        ),
        'leyyo.protect.azure.invalid-key',
      );
    }

    // The key ring on it, without PROTECT_MASTER_KEYS.
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(store.records[0]?.masterId, `azure-key-vault:${KEY}/v2`);
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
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
