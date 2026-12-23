<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
                             ░██                        ░██
                             ░██                        ░██
░████████ ░██░████░███████░████████░███████  ░███████░████████
░██    ░██░███   ░██    ░██  ░██  ░██    ░██░██    ░██  ░██
░██    ░██░██    ░██    ░██  ░██  ░█████████░██         ░██
░███   ░██░██    ░██    ░██  ░██  ░██       ░██    ░██  ░██
░██░█████ ░██     ░███████    ░████░███████  ░███████    ░████
░██
░██
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 encryption
🟩 key-ring
🟩 aes-gcm
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/protect

Data protection, like the ASP.NET Core Data Protection API: a protector of a purpose encrypts and
authenticates a value (AES-256-GCM, a key per message derived with HKDF-SHA256), and only a
protector of the same purposes reads it back. The keys form a ring that rotates (90 days), kept in
a store shared by every pod and wrapped there by master keys from the secrets of the deployment.

## Install

```sh
npm i @leyyo/protect @leyyo/core
npm i @leyyo/protect-entity @leyyo/entity # the keys in the application's record store
```

## Set up

```sh
PROTECT_MASTER_KEYS=$(openssl rand -base64 32)   # newest first, separated by ;
PROTECT_REVOKED_KEYS=3;7                         # optional: the ids of revoked keys, see "Revocations"
```

```ts
import { ProtectEntity } from '@leyyo/protect-entity';

ProtectEntity.create().configure({ store: 'main' }).attach(); // the record store 'main'
```

The key ring reads the key store `main` (`dataProtection.get()`); a store of the application's own
is attached with `dataProtection.attach('main', store)`. Without one, the ring keeps its keys in
memory: in `development` and `test` with a developer warning, elsewhere refused at bootstrap
(`leyyo.protect.memory-refused`) unless a reason is given,
`dataProtection.attachMemory('main', { memory: { reason } })` or `PROTECT_MEMORY_REASON`. Memory
keys are gone when the pod ends, and with them every cookie, field and link protected with them;
every pod has keys of its own.

`ProtectionHost` joins the lifecycle when the package is imported: it loads the ring at bootstrap
(the first key is made at once), refreshes it every `ProtectSettings.refreshMs` (one hour) and
makes the next key in time.

## Protect

```ts
const links = dataProtection.forPurpose('velo.account.reset-link');
const token = links.protect(userId, { ttlMs: 900_000 }); // base64url, safe in a URL
links.unprotect(token); // userId

const perTenant = dataProtection.forPurpose('velo.export').forPurpose(`tenant=${tenantId}`);
const sealed = perTenant.protectBytes(bytes); // Uint8Array in, Uint8Array out
perTenant.unprotectBytes(sealed); // bytes
```

`protectBytes` and `unprotectBytes` take and return a `Uint8Array`; a Node.js `Buffer` is one, so it
can be passed as it is. Wrap the result to read it as text on Node.js:
`Buffer.from(perTenant.unprotectBytes(sealed)).toString('utf8')`.

| Error                          | When                                                           |
| ------------------------------ | -------------------------------------------------------------- |
| `ProtectedPayloadInvalidError` | changed, cut, not a payload, or of another purpose             |
| `ProtectedPayloadExpiredError` | read after its `ttlMs` / `expiresAt`                           |
| `ProtectionKeyNotFoundError`   | its key is not in the ring (a reload starts in the background) |
| `ProtectionKeyRevokedError`    | its key was revoked                                            |
| `ProtectionKeyTamperedError`   | its key is revoked and the store was changed to lift that      |
| `ProtectedTextMalformedError`  | a text to protect or sign holds a lone surrogate (`'\uD800'`)  |

### Sign

A value that must stay readable (the path and query of a link) is signed instead: an HMAC-SHA256
under a key of the ring, with the key id and the end inside the signature.

```ts
const links = dataProtection.forPurpose('velo.newsletter.unsubscribe-link');
const signature = links.sign('/newsletters/unsubscribe?email=a%40velo.example', {
  ttlMs: 86_400_000,
});
links.verify('/newsletters/unsubscribe?email=a%40velo.example', signature); // throws when it fails
```

`verify` throws the errors of `unprotect` above; `@leyyo/server` signs the links of its routes
with it (`signedRoutes`).

### Blind indexes

A protected value cannot be compared in a store; its blind index can. `blind` gives the same
index for the same text and purposes (an HMAC-SHA256 under a key of the ring, the key id in
front, 50 characters), so a column or a field next to the payload finds the record by equality
without holding the text. After a rotation new writes get the index of the new key, so a query
looks for every index of `blindAll` (the keys not revoked, newest first).

```ts
const emails = dataProtection.forPurpose('velo.crm.customer-email').forPurpose('tenant=t1');
row.email = emails.protect(email); // the value, read back with unprotect
row.emailIndex = emails.blind(email.trim().toLowerCase()); // found by equality
// a query: where emailIndex in (...)
const indexes = emails.blindAll(input.trim().toLowerCase());
```

An index tells which records share a value and nothing more; normalize the text first when one
value may be spelled several ways. `@Encrypted({ isSearchable: true })` of `@leyyo/entity` keeps
one for a field and turns `eq` and `in` filters into it.

A payload and a signature have one text: `unprotect` and `verify` refuse every other spelling of
the same bytes (another last character, one more character) as `ProtectedPayloadInvalidError`.
An application that records the one-time tokens it accepted keys the record on a hash of the
token's bytes all the same.

None has an HTTP status: the caller decides what a failure means (a cookie that fails is absent).
Developer errors: `leyyo.protect.not-ready` (before the ring is loaded), `no-source` (no key
store attached under the name), `unknown`, `invalid-name`, `name-taken`, `memory-refused`,
`no-master-key`, `invalid-master-key`, `master-key-mismatch`, `master-keys-set`, `invalid-settings`,
`invalid-purpose`, `invalid-expiry`, `unknown-key`, `key-taken`.

## The key ring

```ts
keyRing.keys; // id, createdAt, activatesAt, expiresAt, revokedAt, masterId; never the key
keyRing.defaultKey; // the key that protects now
await keyRing.revoke(3, 'leaked in a log'); // its payloads fail; a new default at once
await keyRing.rewrap(); // after a new master key was put first in PROTECT_MASTER_KEYS
keyRing.onChange((keys) => audit.keysChanged(keys)); // a new key, a revocation, another default
keyRing.tampered; // the ids of the keys whose revocation was lifted in the store; [] is healthy
```

A pod learns of a key another pod made or revoked at its next refresh (`refreshMs`, an hour), so a
revoked key still opens payloads elsewhere until then. `keyRing.broadcast` closes that gap through
a broker: the pod whose keys changed publishes on a topic, and every pod that hears it through the
hub of `@leyyo/core` loads the ring again (protect-t71). Set it once, at startup:

```ts
hub.useTopics(brokerHubTopics('main')); // the hub's topic source, once per application
keyRing.broadcast({
  topic: 'velo.keys-changed',
  publish: (topic, data) => brokers.get().publish(topic, { data }),
});
```

Only the fact travels (`{ reason: 'keys-changed' }`), never a key. A pod that changed because it
heard does not publish again, and neither does the first load of a starting pod; a publish that
fails is logged and the other pods fall back to their refresh. Twice is
`leyyo.protect.broadcast-set`.

`ProtectSettings` (`leyyo.protect.ProtectSettings` in the settings files): `keyLifetimeMs` (90
days), `renewBeforeMs` (2 days), `activationDelayMs` (2 days), `refreshMs` (1 hour),
`unknownKeyRefreshMs` (10 s), `maxKeys` (1000), `unwrapCacheMs` (1 day, only with a key management
service); they must hold `refreshMs < activationDelayMs <= renewBeforeMs < keyLifetimeMs` and
`2 * refreshMs <= unwrapCacheMs`. When no new key could be made,
the latest key protects past its expiry for `renewBeforeMs` more, then nothing protects
(`ProtectionKeyNotFoundError`) until a key is made; its payloads still open (protect-t70).

When the store holds keys and none of them unwraps with `PROTECT_MASTER_KEYS` (the master of
another environment, or the old one removed before `rewrap`), the load fails with
`leyyo.protect.master-key-mismatch`: the application does not start, and a running ring keeps its
keys. Only an empty store gets a first key made on its own. When only some keys do not unwrap and
one of them is still live (a pod with a stale master list during a rotation), the ring makes no
key of its own and logs an error at each refresh until the masters are corrected (protect-t69).

### Master keys in a key management service

Instead of `PROTECT_MASTER_KEYS`, a key management service wraps and unwraps the data keys: the
master key stays outside the process, and the service logs every use of it. One provider per
application, set once at startup:

```ts
masterKeys.use(new AwsMasterKeyProvider({ client: new KMSClient(), key: 'arn:aws:kms:...' }));
```

| Package                | Service                      | The binding of a key is                       |
| ---------------------- | ---------------------------- | --------------------------------------------- |
| `@leyyo/protect-aws`   | AWS KMS                      | the encryption context                        |
| `@leyyo/protect-gcp`   | Google Cloud KMS             | the additional authenticated data             |
| `@leyyo/protect-azure` | Azure Key Vault (an RSA key) | signed by the key, since `wrapKey` binds none |
| `@leyyo/protect-vault` | Vault Transit, OpenBao       | the `associated_data`                         |

- The stored keys keep their format: `masterId` names the provider and the key of the service
  that wrapped, with its version where the service has versions, and `wrapped` is what the service
  answered. The revocation sealed in the wrapping (below) holds as with the master keys of the
  configuration: the provider is given the same binding, with `|revoked` for a revoked key
  (protect-t102).
- **Moving in**: set the provider and keep `PROTECT_MASTER_KEYS`; old keys still unwrap with it,
  new keys go to the service. `await keyRing.rewrap()` once moves every key; then the variable
  goes (protect-t100). `masterKeys.use(old, { isUnwrapOnly: true })` does the same between two
  services (protect-t107).
- **Rotation in the service**: a stored key names the version that wrapped it and still unwraps
  with it; new keys take the newest version, and `keyRing.rewrap()` moves the rest (protect-t101).
- **In memory only, for a bounded time**: an unwrapped data key lives in the memory of the pod and
  nowhere else. A load
  asks the service again once half of `ProtectSettings.unwrapCacheMs` (a day) has passed, or when
  the stored record changed (protect-t103); a key the service has not unwrapped again within the
  whole time is not used any more (`ProtectionKeyNotFoundError`, an error log), so an access
  withdrawn in the service holds on every pod within a day (protect-t105).
- **When the service cannot be used** (unreachable, throttled, access denied, key disabled), the
  load fails with `MasterKeyUnavailableError` (503): a starting application does not start, a
  running ring keeps its keys for the time above. It never falls back to `PROTECT_MASTER_KEYS` or
  another key and makes no key meanwhile (protect-t104). A key revoked meanwhile is revoked by its
  `revokedAt` alone and logged as not sealed; `keyRing.rewrap()` seals it later (protect-t106).
- **No key material** in logs, errors or ids: the error names the provider, the key of the
  service, the operation and what the service said (`reason`, `serviceStatus`); the error of the
  service is not attached, since a request to wrap carries the data key (protect-t108).
- A provider of your own implements `MasterKeyProvider` (`name`, `isRemote`, `owns`, `wrap`,
  `unwrap`); what it must keep is written on the interface.

### Revocations

A revocation cannot be lifted, also not by someone who may write the key store (protect-3). Who
is meant: a person or a process that can change the records of the store, but has neither the
master keys nor the configuration of the pods.

| What they do in the store                               | What happens                                                                    |
| ------------------------------------------------------- | ------------------------------------------------------------------------------- |
| remove `revokedAt` (or change it)                       | caught on every pod, always: the key stays revoked (protect-t88)                |
| put the whole record back as it was before              | caught on every pod that saw the revocation while it runs (protect-t89), and on |
|                                                         | every pod that has the id in `PROTECT_REVOKED_KEYS` (protect-t90)               |
| put the record back, then a pod starts without the list | **not caught**: that pod reads the key as live (protect-t91)                    |
| add `revokedAt` to a live key, or damage a record       | the key is revoked or left out; they can refuse service, never read or lift     |

How it works: `keyRing.revoke(id)` wraps the data key again in the same write, with a wrapping
that says "revoked" and that only the master key makes, so the wrapping, not the `revokedAt`
field, decides (protect-t87). The record of before the revocation is a genuine record of the
master key, though: nothing inside the store tells it from the present, because whoever writes
the store can put back everything in it. That needs a fact kept out of their reach, and there are
two:

- `PROTECT_REVOKED_KEYS`: after `keyRing.revoke(3)`, add `3` to it where the master keys are kept
  and deploy; never remove an id. A listed key is revoked whatever the store says. This is the
  step the operator owes; until it is deployed, only the running pods hold the revocation.
- Or change the master key after the revocation (new one first, `keyRing.rewrap()`, old one
  removed): the old record is wrapped by a master key that is gone and no longer unwraps
  (protect-t95).

A key whose revocation was lifted is logged as an error at every load, listed in
`keyRing.tampered`, and its payloads and signatures fail with `ProtectionKeyTamperedError`, a
`ProtectionKeyRevokedError`, so code that handles a revoked key needs no change (protect-t92).
`await keyRing.revoke(id)` writes the revocation again (protect-t93). A key revoked before this
(only `revokedAt`) stays revoked; `keyRing.rewrap()` gives it the wrapping (protect-t94). The date
and the reason of a revocation are notes for people and are not authenticated.

Keys are never deleted by the package; old payloads need them (protect-t59). See `docs/design.md` of the
repository for the format, the rotation and the threats it covers.

## A store of your own

```ts
class MyKeyStore implements ProtectionKeyStore {
  list(): Promise<readonly StoredProtectionKey[]> { ... }
  insert(key: StoredProtectionKey): Promise<boolean> { ... } // false when the id is taken
  update(id: number, changes: ProtectionKeyChanges): Promise<void> { ... }
}
```

`@leyyo/protect-sql` is such a store for a connection of `@leyyo/sql` (its table, its schema step
and its order at bootstrap); `@leyyo/protect-entity` one for a record store.

`ProtectionHost` loads the ring at bootstrap, so the store must be readable by then. A store on a
pool that opens in the same stage (a document store, a SQL table of your own) orders itself with a host of its own:
after the pool, and after its migrations when they make the table, before `ProtectionHost`.
Without it the load runs first and fails with the pool's unavailable error (`SqlUnavailableError`).

```ts
import { Injectable, OnBootstrap } from '@leyyo/core';
import { ProtectionHost } from '@leyyo/protect';
import { SqlMigrateHost } from '@leyyo/sql-migrate'; // or SqlHost of @leyyo/sql without migrations

@Injectable()
export class KeyStoreOrder {
  /** Nothing to do; its place in the order is what counts. */
  @OnBootstrap({ after: [SqlMigrateHost], before: [ProtectionHost] })
  order(): Promise<void> {
    return Promise.resolve();
  }
}
```

`@leyyo/protect-entity` does this for the record stores (`EntityKeyStoreHost`), `@leyyo/protect-sql`
for the SQL connections (`SqlKeyStoreHost`).

## Tests

```ts
config.load({
  sources: [testTool.source({ PROTECT_MASTER_KEYS: randomBytes(32).toString('base64') })],
});
dataProtection.attachMemory(); // or attach('main', new MemoryKeyStore()) of @leyyo/protect/testing
await keyRing.refresh();
```

## Errors in the manifest

The package's `dist/leyyo.manifest.json` lists every error class with its FQN, its status and its
message, so a client, a catalog or the documentation finds an error by the name it travels with
(`toPublicJSON().name`).

## Other packages

`@leyyo/caller-cookie`, `@leyyo/caller-csrf` and `@leyyo/entity` have it as an optional peer and
find `dataProtection` on `globalThis` (`Symbol.for(DATA_PROTECTION_KEY)`) without importing it.
