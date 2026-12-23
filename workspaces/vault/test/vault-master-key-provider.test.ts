import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { config, logger, provider as providers, settings, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { HttpClient, httpClients } from '@leyyo/http';
import { MemoryHttpClientProvider, type MemoryHttpClientHandler } from '@leyyo/http/testing';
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
import { VaultMasterKeyProvider } from '@leyyo/protect-vault';

/** The body of a request to `encrypt` or `decrypt`. */
interface TransitRequest {
  readonly plaintext?: string;
  readonly ciphertext?: string;
  readonly associated_data?: string;
  readonly key_version?: number;
}

/**
 * The transit engine in memory, as far as `encrypt` and `decrypt` of an `aes256-gcm96` key go:
 * `POST /v1/{mount}/encrypt|decrypt/{key}`, ciphertexts as `vault:v<version>:<base64>`, the
 * `associated_data` as the additional data of the AES-256-GCM, `key_version`, rotation and
 * `min_decryption_version`; 400 for what does not open, 403 without the token.
 */
class TransitMemory {
  readonly asked: { readonly path: string; readonly body: TransitRequest }[] = [];
  /** The status every call fails with, when set. */
  failure: number | undefined;
  /** A server that does not know `associated_data`: it binds nothing. */
  ignoresAssociatedData = false;
  minDecryptionVersion = 1;
  private readonly _keys = new Map<string, Buffer[]>();

  readonly handler: MemoryHttpClientHandler = (request) => {
    const url = new URL(request.url);
    const body = JSON.parse(new TextDecoder().decode(request.body as Uint8Array)) as TransitRequest;
    this.asked.push({ path: url.pathname, body });
    const match = /^\/v1\/(.+)\/(encrypt|decrypt)\/([^/]+)$/.exec(url.pathname);
    const versions =
      match === null ? undefined : this._keys.get(`${match[1] ?? ''}/${match[3] ?? ''}`);
    if (this.failure !== undefined) {
      return this._reply(this.failure, { errors: ['down'] });
    }
    if (request.headers['X-Vault-Token'] !== 'root-token') {
      return this._reply(403, { errors: ['permission denied'] });
    }
    if (versions === undefined) {
      return this._reply(match?.[2] === 'decrypt' ? 400 : 404, {
        errors: ['encryption key not found'],
      });
    }
    const aad = this.ignoresAssociatedData
      ? Buffer.alloc(0)
      : Buffer.from(body.associated_data ?? '', 'base64');
    if (match?.[2] === 'encrypt') {
      const version = body.key_version ?? versions.length;
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', must(versions[version - 1]), nonce);
      cipher.setAAD(aad);
      const sealed = Buffer.concat([
        nonce,
        cipher.update(Buffer.from(body.plaintext ?? '', 'base64')),
        cipher.final(),
        cipher.getAuthTag(),
      ]);
      return this._reply(200, {
        data: {
          ciphertext: `vault:v${String(version)}:${sealed.toString('base64')}`,
          key_version: version,
        },
      });
    }
    const parts = /^vault:v(\d+):(.+)$/.exec(body.ciphertext ?? '');
    const version = Number(parts?.[1]);
    const key = versions[version - 1];
    if (parts === null || key === undefined || version < this.minDecryptionVersion) {
      return this._reply(400, { errors: ['invalid ciphertext'] });
    }
    try {
      const sealed = Buffer.from(parts[2] ?? '', 'base64');
      const decipher = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12));
      decipher.setAAD(aad);
      decipher.setAuthTag(sealed.subarray(sealed.length - 16));
      const plain = Buffer.concat([
        decipher.update(sealed.subarray(12, sealed.length - 16)),
        decipher.final(),
      ]);
      return this._reply(200, { data: { plaintext: plain.toString('base64') } });
    } catch {
      return this._reply(400, { errors: ['cipher: message authentication failed'] });
    }
  };

  create(mount: string, key: string): this {
    this._keys.set(`${mount}/${key}`, [randomBytes(32)]);
    return this;
  }

  rotate(mount: string, key: string): void {
    this._keys.get(`${mount}/${key}`)?.push(randomBytes(32));
  }

  private _reply(status: number, body: unknown): ReturnType<MemoryHttpClientHandler> {
    return {
      status,
      headers: { 'content-type': 'application/json' },
      body: new TextEncoder().encode(JSON.stringify(body)),
    };
  }
}

/** Puts a transit engine behind the HTTP client `vault`. */
function vaultOf(
  transit = new TransitMemory().create('transit', 'protect'),
  token = 'root-token',
): TransitMemory {
  MemoryHttpClientProvider.create().handle(transit.handler).attach();
  new HttpClient({
    name: 'vault',
    baseUrl: 'https://vault.test:8200',
    timeoutMs: 1000,
    headers: { 'X-Vault-Token': token },
  }).attach();
  return transit;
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
  httpClients.$testReset();
  providers.$testClear('http-client');
  config.$testReset();
  settings.$testReset();
  logger.$testReset();
});

describe('VaultMasterKeyProvider', () => {
  test('[protect-t112] Vault Transit wraps and unwraps the data keys of the ring, bound by the associated data; a server that ignores it is refused (a fake of the HTTP API; the real server is protect-t116 to protect-t120)', async () => {
    const transit = vaultOf();
    const provider = new VaultMasterKeyProvider({ client: 'vault', key: 'protect' });
    assert.equal(provider.name, 'vault-transit');
    assert.equal(provider.owns('vault-transit:transit/protect:v1'), true);
    assert.equal(provider.owns('vault-transit:transit/other:v1'), false);
    assert.equal(provider.owns('vault-transit:kv/protect:v1'), false);
    assert.equal(provider.owns('vault-transit:transit/protect'), false);

    const dataKey = randomBytes(32);
    const wrapped = await provider.wrap(dataKey, 'binding-1');
    assert.equal(wrapped.masterId, 'vault-transit:transit/protect:v1');
    assert.match(wrapped.wrapped, /^vault:v1:/);
    const encrypt = must(transit.asked[0]);
    assert.equal(encrypt.path, '/v1/transit/encrypt/protect');
    assert.equal(Buffer.from(encrypt.body.associated_data ?? '', 'base64').toString(), 'binding-1');
    assert.equal(transit.asked.length, 2, 'the first wrap checks that another binding is refused');
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(await provider.unwrap(wrapped, 'binding-1|revoked'), undefined);
    await provider.wrap(dataKey, 'b');
    assert.equal(transit.asked.length, 5, 'the check runs once per process');
    // A ciphertext of another version than the master id names is not sent at all.
    const sent = transit.asked.length;
    assert.equal(
      await provider.unwrap({ ...wrapped, masterId: 'vault-transit:transit/protect:v2' }, 'b'),
      undefined,
    );
    assert.equal(await provider.unwrap({ ...wrapped, wrapped: 'no ciphertext' }, 'b'), undefined);
    assert.equal(transit.asked.length, sent);

    // After a rotation the newest version wraps, older ones unwrap down to min_decryption_version,
    // and a sealed revocation stays with its version.
    transit.rotate('transit', 'protect');
    assert.equal((await provider.wrap(dataKey, 'b')).masterId, 'vault-transit:transit/protect:v2');
    assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
    assert.equal(
      (await provider.wrap(dataKey, 'b', wrapped.masterId)).masterId,
      'vault-transit:transit/protect:v1',
    );
    assert.equal(transit.asked.at(-1)?.body.key_version, 1);
    transit.minDecryptionVersion = 2;
    assert.equal(await provider.unwrap(wrapped, 'binding-1'), undefined);
    transit.minDecryptionVersion = 1;
    // A transit key that is not there is no "does not open": the 400 of the server says so.
    const moved = new VaultMasterKeyProvider({
      client: 'vault',
      key: 'protect',
      oldKeys: ['gone'],
    });
    const gone = await testTool.rejectionOf(
      moved.unwrap(
        { masterId: 'vault-transit:transit/gone:v1', wrapped: wrapped.wrapped },
        'binding-1',
      ),
    );
    assert.ok(gone instanceof MasterKeyUnavailableError);
    assert.equal(gone.params['reason'], 'key-not-found');
    assert.equal(gone.params['serviceStatus'], 400);

    // Down, sealed, throttled: MasterKeyUnavailableError, without the data key.
    for (const failure of [503, 500, 429, 404]) {
      transit.failure = failure;
      for (const work of [provider.wrap(dataKey, 'b'), provider.unwrap(wrapped, 'binding-1')]) {
        const error = await testTool.rejectionOf(work);
        assert.ok(error instanceof MasterKeyUnavailableError, String(failure));
        assert.equal(error.params['provider'], 'vault-transit');
        assert.equal(error.$causes.length, 0);
        assert.equal(JSON.stringify(error.toJSON()).includes(dataKey.toString('base64')), false);
      }
    }
    // A refused encrypt is not "does not open": only a decrypt answers that.
    transit.failure = 400;
    assert.ok(
      (await testTool.rejectionOf(provider.wrap(dataKey, 'b'))) instanceof
        MasterKeyUnavailableError,
    );
    transit.failure = undefined;

    for (const options of [
      { client: 'vault', key: 'a/b' },
      { client: 'vault', key: 'protect', mount: 'tran sit' },
      { client: 'vault', key: 'protect', oldKeys: ['x:v1'] },
    ]) {
      assert.equal(
        testTool.codeOf(() => new VaultMasterKeyProvider(options)),
        'leyyo.protect.vault.invalid-name',
      );
    }

    // The key ring on it, without PROTECT_MASTER_KEYS.
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    const store = new MemoryKeyStore();
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.equal(store.records[0]?.masterId, 'vault-transit:transit/protect:v2');
    const p = dataProtection.forPurpose('t');
    const payload = p.protect('x');
    await keyRing.revoke(1);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyRevokedError);
    await lift(store, 1);
    await testResets.$testRun();
    // A setup mistake (the HTTP client is not attached) stays the developer error it is.
    assert.equal(
      await testTool.rejectionCodeOf(provider.unwrap(wrapped, 'binding-1')),
      'leyyo.http.client.unknown',
    );
    vaultOf(transit);
    config.load({ sources: [testTool.source({})] });
    masterKeys.use(provider);
    dataProtection.attach('main', store);
    await keyRing.refresh();
    assert.deepEqual(keyRing.tampered, [1]);
    assert.ok(testTool.errorOf(() => p.unprotect(payload)) instanceof ProtectionKeyTamperedError);
    assert.equal(p.unprotect(p.protect('y')), 'y');

    // A server that ignores associated_data binds nothing: the first wrap of a process sees it.
    transit.ignoresAssociatedData = true;
    const unbound = new VaultMasterKeyProvider({ client: 'vault', key: 'protect' });
    assert.equal(
      await testTool.rejectionCodeOf(unbound.wrap(dataKey, 'binding-1')),
      'leyyo.protect.vault.binding-ignored',
    );
    // Without a token the server refuses: unavailable, never "does not open".
    httpClients.$testReset();
    providers.$testClear('http-client');
    transit.ignoresAssociatedData = false;
    vaultOf(transit, 'other');
    const refused = await testTool.rejectionOf(provider.unwrap(wrapped, 'binding-1'));
    assert.ok(refused instanceof MasterKeyUnavailableError);
  });
});
