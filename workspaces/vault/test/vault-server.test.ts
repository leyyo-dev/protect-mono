import { afterAll, afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { config, logger, provider as providers, settings, testResets } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import { HttpClient, httpClients } from '@leyyo/http';
import { FetchProvider } from '@leyyo/http-fetch';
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
import { vitestKit } from '@leyyo/test/vitest';

// Runs against a real Vault (or OpenBao) when PROTECT_VAULT_URL and PROTECT_VAULT_TOKEN are set
// (keys of the tests only: the address of the server and a token that may make, rotate and delete
// transit keys; the ly-vault container of leyyo/docker-compose gives both, with the transit
// engine at `transit`); skipped otherwise. Each test makes transit keys of its own and the run
// deletes them at its end, so a shared server is fine.
const live = testTool.envOf('PROTECT_VAULT');
const liveUrl = live['url'];
const liveToken = live['token'];
const RUN = `protect-t${String(process.pid)}-${randomBytes(3).toString('hex')}`;
/** The transit keys of the run, deleted at its end. */
const made = new Set<string>();

/** One call of the HTTP API as the operator of the server, apart from the provider's client. */
async function vault(
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  body?: Record<string, unknown>,
  token = liveToken,
): Promise<{ readonly status: number; readonly data: Record<string, unknown> }> {
  const response = await fetch(`${liveUrl ?? ''}/v1/${path}`, {
    method,
    headers: { 'X-Vault-Token': token ?? '', 'Content-Type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  const answer = (text === '' ? {} : JSON.parse(text)) as { data?: Record<string, unknown> };
  return { status: response.status, data: answer.data ?? {} };
}

/** Makes a transit key of the run and gives its name. */
async function keyOf(suffix: string, options: Record<string, unknown> = {}): Promise<string> {
  const name = `${RUN}-${suffix}`;
  const reply = await vault('POST', `transit/keys/${name}`, { type: 'aes256-gcm96', ...options });
  assert.ok(reply.status === 200 || reply.status === 204, String(reply.status));
  made.add(name);
  return name;
}

/** Attaches the HTTP client `vault` of the provider: the fetch provider and the token. */
function attach(token = liveToken): void {
  FetchProvider.create().client({ timeoutMs: 10_000 }).attach();
  new HttpClient({
    name: 'vault',
    baseUrl: liveUrl ?? '',
    timeoutMs: 10_000,
    headers: { 'X-Vault-Token': token ?? '' },
  }).attach();
}

/** Lets go of the HTTP client, so a test can attach another one. */
function detach(): void {
  httpClients.$testReset();
  providers.$testClear('http-client');
}

/** What a writer of the key store does: removes the revocation of a key. */
async function lift(store: MemoryKeyStore, id: number): Promise<void> {
  await store.update(id, {
    revokedAt: undefined,
    revokeReason: undefined,
  } as unknown as ProtectionKeyChanges);
}

/** Base64 of a text, as the transit API takes its `associated_data`. */
function base64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

afterEach(async () => {
  await testResets.$testRun();
  detach();
  config.$testReset();
  settings.$testReset();
  logger.$testReset();
});

afterAll(async () => {
  for (const name of made) {
    await vault('POST', `transit/keys/${name}/config`, { deletion_allowed: true });
    await vault('DELETE', `transit/keys/${name}`);
  }
});

describe.skipIf(liveUrl === undefined || liveToken === undefined)(
  'VaultMasterKeyProvider on a real server',
  { timeout: 60_000 },
  () => {
    vitestKit.useRealRun({
      package: '@leyyo/protect-vault',
      target: 'HashiCorp Vault 2.2 (hashicorp/vault:2.2)',
      kind: 'container',
    });
    test('[protect-t116] a real transit key wraps and unwraps a data key; the binding is the associated data of the server', async () => {
      attach();
      const key = await keyOf('wrap');
      const provider = new VaultMasterKeyProvider({ client: 'vault', key });
      const dataKey = randomBytes(32);
      const wrapped = await provider.wrap(dataKey, 'binding-1');
      assert.equal(wrapped.masterId, `vault-transit:transit/${key}:v1`);
      assert.match(wrapped.wrapped, /^vault:v1:[A-Za-z0-9+/]+={0,2}$/);
      assert.ok(wrapped.wrapped.length <= 2000, 'fits the column of @leyyo/protect-sql');
      assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
      // Another binding, a revoked one, a changed and a cut ciphertext do not open.
      assert.equal(await provider.unwrap(wrapped, 'binding-2'), undefined);
      assert.equal(await provider.unwrap(wrapped, 'binding-1|revoked'), undefined);
      const last = wrapped.wrapped.at(-5) === 'A' ? 'B' : 'A';
      const changed = `${wrapped.wrapped.slice(0, -5)}${last}${wrapped.wrapped.slice(-4)}`;
      assert.equal(await provider.unwrap({ ...wrapped, wrapped: changed }, 'binding-1'), undefined);
      assert.equal(
        await provider.unwrap({ ...wrapped, wrapped: 'vault:v1:AAAA' }, 'binding-1'),
        undefined,
      );
      // Asked of the server without the provider: it opens with the binding as associated_data,
      // and refuses without it, so it is the server that authenticates the binding.
      const opened = await vault('POST', `transit/decrypt/${key}`, {
        ciphertext: wrapped.wrapped,
        associated_data: base64('binding-1'),
      });
      assert.equal(opened.status, 200);
      assert.equal(opened.data['plaintext'], dataKey.toString('base64'));
      const unbound = await vault('POST', `transit/decrypt/${key}`, {
        ciphertext: wrapped.wrapped,
      });
      assert.equal(unbound.status, 400);
      // Two wrappings of one key differ (a nonce each), and both open.
      const again = await provider.wrap(dataKey, 'binding-1');
      assert.notEqual(again.wrapped, wrapped.wrapped);
      assert.deepEqual(await provider.unwrap(again, 'binding-1'), dataKey);
    });

    test('[protect-t117] after a rotation on the server the new version wraps, older ones unwrap down to min_decryption_version, and a wrapping can stay with its version', async () => {
      attach();
      const key = await keyOf('rotate');
      const provider = new VaultMasterKeyProvider({ client: 'vault', key });
      const dataKey = randomBytes(32);
      const first = await provider.wrap(dataKey, 'b');
      assert.equal((await vault('POST', `transit/keys/${key}/rotate`)).status, 200);
      const second = await provider.wrap(dataKey, 'b');
      assert.equal(second.masterId, `vault-transit:transit/${key}:v2`);
      assert.match(second.wrapped, /^vault:v2:/);
      assert.deepEqual(await provider.unwrap(first, 'b'), dataKey);
      assert.deepEqual(await provider.unwrap(second, 'b'), dataKey);
      // A sealed revocation is wrapped again by the version that wrapped the key (`stayWith`).
      const stayed = await provider.wrap(dataKey, 'b|revoked', first.masterId);
      assert.equal(stayed.masterId, first.masterId);
      assert.match(stayed.wrapped, /^vault:v1:/);
      assert.deepEqual(await provider.unwrap(stayed, 'b|revoked'), dataKey);
      assert.equal(await provider.unwrap(stayed, 'b'), undefined);
      // A version the key does not have yet does not open (and is not an outage).
      const ahead = {
        masterId: `vault-transit:transit/${key}:v9`,
        wrapped: first.wrapped.replace(/^vault:v1:/, 'vault:v9:'),
      };
      assert.equal(await provider.unwrap(ahead, 'b'), undefined);
      // Below min_decryption_version nothing opens, and nothing is wrapped with it any more.
      const raised = await vault('POST', `transit/keys/${key}/config`, {
        min_decryption_version: 2,
      });
      assert.equal(raised.status, 200);
      assert.equal(await provider.unwrap(first, 'b'), undefined);
      assert.deepEqual(await provider.unwrap(second, 'b'), dataKey);
      assert.ok(
        (await testTool.rejectionOf(provider.wrap(dataKey, 'b', first.masterId))) instanceof
          MasterKeyUnavailableError,
      );
    });

    test('[protect-t118] the probe of the first wrap passes on a real server; a key without associated data or a derived key is refused by the server, so nothing is wrapped unbound', async () => {
      attach();
      const key = await keyOf('probe');
      const provider = new VaultMasterKeyProvider({ client: 'vault', key });
      const dataKey = randomBytes(32);
      // No `leyyo.protect.vault.binding-ignored`: the server refused the other binding.
      const wrapped = await provider.wrap(dataKey, 'binding-1');
      assert.deepEqual(await provider.unwrap(wrapped, 'binding-1'), dataKey);
      for (const [suffix, options] of [
        ['rsa', { type: 'rsa-2048' }],
        ['derived', { type: 'aes256-gcm96', derived: true }],
      ] as const) {
        const other = await keyOf(suffix, options);
        const unbound = new VaultMasterKeyProvider({ client: 'vault', key: other });
        const refused = await testTool.rejectionOf(unbound.wrap(dataKey, 'binding-1'));
        assert.ok(refused instanceof MasterKeyUnavailableError, suffix);
        assert.equal(refused.params['reason'], 'BadRequestError', suffix);
        assert.equal(JSON.stringify(refused.toJSON()).includes(dataKey.toString('base64')), false);
        // As a key that only unwraps it is no "does not open" either: the key is the trouble.
        const old = new VaultMasterKeyProvider({ client: 'vault', key, oldKeys: [other] });
        const unusable = await testTool.rejectionOf(
          old.unwrap(
            { masterId: `vault-transit:transit/${other}:v1`, wrapped: wrapped.wrapped },
            'binding-1',
          ),
        );
        assert.ok(unusable instanceof MasterKeyUnavailableError, suffix);
        assert.equal(unusable.params['reason'], 'key-unusable', suffix);
      }
    });

    test('[protect-t119] a transit key that is gone and a token that is refused are an unavailable master key, never "does not open"; a token that may create keys makes a missing key at the first wrap', async () => {
      attach();
      const key = await keyOf('gone');
      const provider = new VaultMasterKeyProvider({ client: 'vault', key });
      const dataKey = randomBytes(32);
      const wrapped = await provider.wrap(dataKey, 'binding-1');
      // The operator deletes the key: its wrappings are lost, and the server says 400.
      await vault('POST', `transit/keys/${key}/config`, { deletion_allowed: true });
      assert.equal((await vault('DELETE', `transit/keys/${key}`)).status, 204);
      const gone = await testTool.rejectionOf(provider.unwrap(wrapped, 'binding-1'));
      assert.ok(gone instanceof MasterKeyUnavailableError);
      assert.equal(gone.params['reason'], 'key-not-found');
      assert.equal(gone.params['masterId'], wrapped.masterId);
      assert.equal(gone.$causes.length, 0);
      // With a token that may create keys (the root token here) `encrypt` makes the missing key
      // again, as a new key: the old wrapping still does not open. A policy with `update` alone
      // on `encrypt` keeps a mistyped name from making a key.
      const remade = await provider.wrap(dataKey, 'binding-1');
      assert.equal(remade.masterId, wrapped.masterId);
      assert.equal(await provider.unwrap(wrapped, 'binding-1'), undefined);
      assert.deepEqual(await provider.unwrap(remade, 'binding-1'), dataKey);
      // A mount that is not there (404) and a refused token (403) are unavailable too.
      const elsewhere = new VaultMasterKeyProvider({ client: 'vault', key, mount: `${RUN}-none` });
      for (const work of [
        elsewhere.wrap(dataKey, 'b'),
        elsewhere.unwrap(
          { masterId: `vault-transit:${RUN}-none/${key}:v1`, wrapped: wrapped.wrapped },
          'b',
        ),
      ]) {
        assert.ok((await testTool.rejectionOf(work)) instanceof MasterKeyUnavailableError);
      }
      detach();
      attach('not-a-token-of-this-server');
      for (const work of [provider.wrap(dataKey, 'b'), provider.unwrap(remade, 'binding-1')]) {
        const refused = await testTool.rejectionOf(work);
        assert.ok(refused instanceof MasterKeyUnavailableError);
        assert.equal(JSON.stringify(refused.toJSON()).includes(dataKey.toString('base64')), false);
      }
    });

    test('[protect-t120] the key ring on a real transit key: a revocation is sealed in the wrapping, a lifted one is seen as tampering, and rewrap moves the keys to a rotated version', async () => {
      attach();
      const key = await keyOf('ring');
      const provider = new VaultMasterKeyProvider({ client: 'vault', key });
      config.load({ sources: [testTool.source({})] });
      masterKeys.use(provider);
      const store = new MemoryKeyStore();
      dataProtection.attach('main', store);
      await keyRing.refresh();
      assert.equal(store.records[0]?.masterId, `vault-transit:transit/${key}:v1`);
      const protector = dataProtection.forPurpose('t');
      const payload = protector.protect('x');
      assert.equal(protector.unprotect(payload), 'x');

      // Revoked: the wrapping is made again with the binding of a revoked key, by its version.
      const firstKey = (): { readonly wrapped: string; readonly masterId: string } => {
        const record = store.records.find((r) => r.id === 1);
        assert.ok(record !== undefined);
        return record;
      };
      const before = firstKey().wrapped;
      await keyRing.revoke(1);
      assert.notEqual(firstKey().wrapped, before);
      assert.equal(firstKey().masterId, `vault-transit:transit/${key}:v1`);
      assert.ok(
        testTool.errorOf(() => protector.unprotect(payload)) instanceof ProtectionKeyRevokedError,
      );

      // A writer of the store lifts the revocation: a new process sees the key as tampered with,
      // since the server opens its wrapping only with the binding of a revoked key.
      await lift(store, 1);
      await testResets.$testRun();
      detach();
      attach();
      config.load({ sources: [testTool.source({})] });
      masterKeys.use(provider);
      dataProtection.attach('main', store);
      await keyRing.refresh();
      assert.deepEqual(keyRing.tampered, [1]);
      const fresh = dataProtection.forPurpose('t');
      assert.ok(
        testTool.errorOf(() => fresh.unprotect(payload)) instanceof ProtectionKeyTamperedError,
      );
      const current = fresh.protect('y');
      assert.equal(fresh.unprotect(current), 'y');

      // The transit key is rotated: rewrap moves the live keys to the new version.
      assert.equal((await vault('POST', `transit/keys/${key}/rotate`)).status, 200);
      const live2 = store.records.filter((r) => r.revokedAt === undefined && r.id !== 1);
      assert.ok(live2.length > 0);
      assert.ok(live2.every((r) => r.masterId === `vault-transit:transit/${key}:v1`));
      assert.ok((await keyRing.rewrap()) >= live2.length);
      for (const record of store.records.filter((r) => r.id !== 1)) {
        assert.equal(record.masterId, `vault-transit:transit/${key}:v2`, String(record.id));
      }
      assert.equal(fresh.unprotect(current), 'y');
    });
  },
);
