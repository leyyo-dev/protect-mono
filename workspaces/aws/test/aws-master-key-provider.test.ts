import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { config, logger, settings, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { DecryptCommand, EncryptCommand } from '@aws-sdk/client-kms';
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
import { AwsMasterKeyProvider, type AwsMasterKeyProviderOptions } from '@leyyo/protect-aws';

const KEY = 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab';
const OTHER = 'arn:aws:kms:eu-west-1:111122223333:key/mrk-99999999999999999999999999999999';

/**
 * KMS in memory, as far as `Encrypt` and `Decrypt` of symmetric keys go: a key has backing
 * versions behind its ARN, the ciphertext names its key and version, and the encryption context
 * is the additional data of the AES-256-GCM. It fails with the names of the errors of KMS.
 */
class FakeKms {
  readonly sent: { readonly command: string; readonly input: Record<string, unknown> }[] = [];
  /** The name of the error every call fails with, when set. */
  failure: string | undefined;
  private readonly _keys = new Map<string, Buffer[]>();

  readonly client: AwsMasterKeyProviderOptions['client'] = {
    send: ((command: unknown) => Promise.resolve().then(() => this._answer(command))) as never,
  };

  create(arn: string): this {
    this._keys.set(arn, [randomBytes(32)]);
    return this;
  }

  rotate(arn: string): void {
    this._keys.get(arn)?.push(randomBytes(32));
  }

  private _answer(command: unknown): unknown {
    if (this.failure !== undefined) {
      throw this._error(this.failure, 500);
    }
    if (command instanceof EncryptCommand) {
      const input = command.input;
      this.sent.push({ command: 'Encrypt', input: { ...input } });
      const versions = this._keys.get(input.KeyId ?? '');
      if (versions === undefined) {
        throw this._error('NotFoundException', 400);
      }
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', must(versions.at(-1)), nonce);
      cipher.setAAD(this._aad(input.EncryptionContext));
      const body = Buffer.concat([cipher.update(must(input.Plaintext)), cipher.final()]);
      const head = Buffer.from(`${input.KeyId ?? ''}|${String(versions.length - 1)}|`);
      return {
        KeyId: input.KeyId,
        CiphertextBlob: new Uint8Array(
          Buffer.concat([Buffer.from([head.length]), head, nonce, body, cipher.getAuthTag()]),
        ),
      };
    }
    assert.ok(command instanceof DecryptCommand);
    const input = command.input;
    this.sent.push({ command: 'Decrypt', input: { ...input } });
    const blob = Buffer.from(must(input.CiphertextBlob));
    const size = blob[0] ?? 0;
    const [arn = '', version = ''] = blob
      .subarray(1, 1 + size)
      .toString()
      .split('|');
    const key = this._keys.get(arn)?.[Number(version)];
    if (key === undefined || blob.length < 1 + size + 28) {
      throw this._error('InvalidCiphertextException', 400);
    }
    if (arn !== input.KeyId) {
      throw this._error('IncorrectKeyException', 400);
    }
    try {
      const rest = blob.subarray(1 + size);
      const decipher = createDecipheriv('aes-256-gcm', key, rest.subarray(0, 12));
      decipher.setAAD(this._aad(input.EncryptionContext));
      decipher.setAuthTag(rest.subarray(rest.length - 16));
      return {
        KeyId: arn,
        Plaintext: new Uint8Array(
          Buffer.concat([decipher.update(rest.subarray(12, rest.length - 16)), decipher.final()]),
        ),
      };
    } catch {
      throw this._error('InvalidCiphertextException', 400);
    }
  }

  private _aad(context: Record<string, string> | undefined): Buffer {
    return Buffer.from(JSON.stringify(Object.entries(context ?? {}).sort()));
  }

  private _error(name: string, status: number): Error {
    return Object.assign(new TypeError(name), { name, $metadata: { httpStatusCode: status } });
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

describe('AwsMasterKeyProvider', () => {
  test('[protect-t109] AWS KMS wraps and unwraps the data keys of the ring, bound by the encryption context (a fake of the client: no LocalStack with KMS, no account)', async () => {
    const kms = new FakeKms().create(KEY).create(OTHER);
    const provider = new AwsMasterKeyProvider({ client: kms.client, key: KEY, oldKeys: [OTHER] });
    assert.equal(provider.name, 'aws-kms');
    assert.equal(provider.isRemote, true);
    assert.equal(provider.owns(`aws-kms:${KEY}`), true);
    assert.equal(provider.owns(`aws-kms:${OTHER}`), true);
    assert.equal(provider.owns(`aws-kms:${KEY}x`), false);
    assert.equal(provider.owns('env-id'), false);

    // The provider alone: the binding is the context, the master id the ARN.
    const dataKey = randomBytes(32);
    const wrapped = await provider.wrap(dataKey, 'binding-1');
    assert.equal(wrapped.masterId, `aws-kms:${KEY}`);
    assert.match(wrapped.wrapped, /^[A-Za-z0-9_-]+$/);
    const encrypt = must(kms.sent[0]).input;
    assert.deepEqual(encrypt['EncryptionContext'], { 'leyyo.protect.binding': 'binding-1' });
    assert.equal(encrypt['KeyId'], KEY);
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(kms.sent[1]?.input['KeyId'], KEY, 'Decrypt names its key');
    assert.equal(await provider.unwrap(wrapped, 'binding-1|revoked'), undefined);
    assert.equal(
      await provider.unwrap({ ...wrapped, masterId: `aws-kms:${OTHER}` }, 'binding-1'),
      undefined,
      'IncorrectKeyException: the record names another key than the one that wrapped',
    );
    assert.equal(
      await provider.unwrap({ ...wrapped, wrapped: `${wrapped.wrapped.slice(0, -3)}AAA` }, 'b'),
      undefined,
    );
    // A rotation in KMS stays behind the ARN; older versions still decrypt.
    kms.rotate(KEY);
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal((await provider.wrap(dataKey, 'b')).masterId, `aws-kms:${KEY}`);
    assert.equal(
      (await provider.wrap(dataKey, 'b', `aws-kms:${OTHER}`)).masterId,
      `aws-kms:${OTHER}`,
      'a sealed revocation stays with its key',
    );

    // Every other failure is MasterKeyUnavailableError, without the data key.
    for (const failure of ['ThrottlingException', 'AccessDeniedException', 'DisabledException']) {
      kms.failure = failure;
      for (const work of [provider.wrap(dataKey, 'b'), provider.unwrap(wrapped, 'binding-1')]) {
        const error = await testTool.rejectionOf(work);
        assert.ok(error instanceof MasterKeyUnavailableError);
        assert.equal(error.params['reason'], failure);
        assert.equal(error.params['serviceStatus'], 500);
        assert.equal(error.params['provider'], 'aws-kms');
        assert.equal(error.$causes.length, 0);
        assert.equal(JSON.stringify(error.toJSON()).includes(dataKey.toString('base64')), false);
      }
    }
    kms.failure = undefined;
    const lost = new AwsMasterKeyProvider({ client: new FakeKms().client, key: KEY });
    assert.equal(
      ((await testTool.rejectionOf(lost.wrap(dataKey, 'b'))) as MasterKeyUnavailableError).params[
        'reason'
      ],
      'NotFoundException',
    );

    // An alias or a bare key id is refused.
    for (const key of ['alias/protect', '1234abcd-12ab-34cd-56ef-1234567890ab']) {
      assert.equal(
        testTool.codeOf(() => new AwsMasterKeyProvider({ client: kms.client, key })),
        'leyyo.protect.aws.invalid-key',
      );
    }

    // The key ring on it, without PROTECT_MASTER_KEYS.
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(store.records[0]?.masterId, `aws-kms:${KEY}`);
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    const before = store.records[0];
    await keyRing.revoke(1);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyRevokedError);
    // A fresh pod; revokedAt was removed in the store: KMS opens it only as revoked.
    await lift(store, 1);
    assert.notEqual(must(store.records[0]).wrapped, before.wrapped);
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
