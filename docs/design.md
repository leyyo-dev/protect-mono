# leyyo/protect-mono design

Built on 2026-11-18 for todo [49] of leyyo/common-mono: a data protection area like the ASP.NET
Core Data Protection API.

## 1. Goal and scope

Protect values that leave the process and come back, or that rest in a store: cookies, CSRF
tokens, links with a token, sensitive fields of records. A protected value is encrypted and
authenticated, readable only by the same application with the same purpose, and keeps reading
after the keys rotate. The application never handles a key: it asks for a protector of a purpose.

```ts
const links = dataProtection.forPurpose('velo.account.reset-link');
const token = links.protect(userId, { ttlMs: 900_000 });
const id = links.unprotect(token); // ProtectedPayloadExpiredError after 15 minutes
```

The first version covers the protector API, the key ring with its rotation, the store contract
with a memory store and a record store, and its first users: the cookies and CSRF tokens of
leyyo/caller-mono and the `@Encrypted` fields of leyyo/entity-mono.

## 2. Packages

| Package                 | Folder              | What it is                                                                    |
| ----------------------- | ------------------- | ----------------------------------------------------------------------------- |
| `@leyyo/protect`        | `workspaces/base`   | protectors, the key ring, the store contract, settings, master keys, the host |
| `@leyyo/protect-entity` | `workspaces/entity` | `ProtectEntity`: the keys as records of `leyyo.protect.ProtectionKey`         |
| `@leyyo/protect-sql`    | `workspaces/sql`    | `ProtectSql`: the keys as rows of one table on a connection of `@leyyo/sql`   |
| `@leyyo/protect-aws`    | `workspaces/aws`    | `AwsMasterKeyProvider`: the master key in AWS KMS (section 8)                 |
| `@leyyo/protect-gcp`    | `workspaces/gcp`    | `GoogleMasterKeyProvider`: the master key in Google Cloud KMS                 |
| `@leyyo/protect-azure`  | `workspaces/azure`  | `AzureMasterKeyProvider`: the master key in Azure Key Vault                   |
| `@leyyo/protect-vault`  | `workspaces/vault`  | `VaultMasterKeyProvider`: the master key in Vault Transit or OpenBao          |

The key store is attached as every store of an area is (common-mono `docs/stores.md`):
`ProtectEntity.create().configure({ store: 'main' }).attach()`, or `dataProtection.attach(name,
store)` for a store of the application; the key ring reads `main`. Without one, `main` is a memory
store (`MemoryKeyStore`, also offered by `@leyyo/protect/testing`): a developer warning in
`development` and `test`, refused elsewhere unless a reason is given (`memory: { reason }`,
`PROTECT_MEMORY_REASON`), since its keys are gone with the pod, and with them every payload
protected with them. The check has no start of its own: it runs where the key ring first reads the
store (`dataProtection.get()`, its one way to it), so a process without a lifecycle is checked too
(looked at on 2026-12-23 for the gap the user closed in the other areas; none here). Each store is
checked and logged once; a refused `main` made by the read is not kept. Since 2026-12-23 a read
before the config stage is not decided yet (the variable cannot be read there) and the next read
is, the line `leyyo.protect.memory.exception` carries a `hint`, and an empty option no longer hides
the variable (before, `memory: { reason: '' }` was refused although `PROTECT_MEMORY_REASON` was
set). The record store is a package of its own (`prd.5.2`):
`@leyyo/protect` stays free of `@leyyo/entity`, so an application that keeps its keys elsewhere (a
store of its own) loads no entity code.

## 3. Decisions

By the user, 2026-11-18:

1. A monorepo of its own, `leyyo/protect-mono`.
2. The data keys live in a store, encrypted at rest with a master key from the config
   (`PROTECT_MASTER_KEYS`, a secret). KMS master keys came on 2026-12-23 (section 8).
3. The first version covers the protector API, the cookies and CSRF tokens of leyyo/caller-mono
   and the encrypted fields of leyyo/entity-mono.

Taken while building it (2026-11-18):

- **A key per message.** The message key is derived with HKDF from the data key, the purposes and
  a random 128-bit key modifier written in the payload (as ASP.NET does). NIST allows at most 2^32
  messages under one key with random 96-bit nonces; a busy application (1000 cookies a second)
  passes that in 50 days, inside the 90 days of a key. One HKDF per message costs microseconds.
- **AES-256-GCM to wrap the data keys, not AES-KW.** One primitive for everything; GCM takes
  additional data, which binds a wrapped key to its id and its times, so a wrapped key cannot be
  moved to another record of the store or given other dates. A wrap happens once per key, so a
  random nonce has no limit to fear. AES-KW (RFC 3394) has no additional data and would add a
  second construction.
- **Key ids are numbers, one more than the highest one in the store.** Two pods that make a key at
  once try the same id; the store's conditional insert lets one in and the other loads it. So
  there is never a second key for the same turn, and the default needs no tie-break in practice;
  the rule still is deterministic (section 5).
- **No HTTP status on the payload errors.** A payload comes from a client (a cookie, a link) or from
  the application's own database; the caller decides what a failure means. A cookie that fails is
  left out (absent); a field that fails is a 500.
- **One error class for a changed, cut, foreign or other-purpose payload**
  (`ProtectedPayloadInvalidError`): the GCM tag fails the same way for all of them, and telling
  them apart would help an attacker. Expired, unknown key and revoked key have a class each.
- **The protector API is synchronous.** Cookies are read synchronously. A payload whose key the
  ring does not know fails at once and starts a reload in the background (at most once per
  `unknownKeyRefreshMs`), so the next request reads it.
- **Optional peers find `dataProtection` on `globalThis`**
  (`Symbol.for('@leyyo/protect/protection')`), the way `packageGuard` keeps its registry: caller
  and entity import `@leyyo/protect` as types only, so an application without it loads nothing.
- **Lists in the environment are separated by `;`** (the leyyo `env.3.4` rule), not by commas.
- **The ring reloads every hour by default** (`refreshMs`; ASP.NET reloads every 24 hours), so a
  revocation reaches every pod within the hour. A pod that makes or revokes a key reloads at once;
  `keyRing.onChange` lets an application tell the other pods through its broker, so they call
  `keyRing.refresh()` before their interval. No broker is needed by the package itself.
- **A SQL key store attached after `SqlKeyStoreHost.prepare`** (record-39, built 2026-12-23).
  Before, the host made or checked the tables of the key stores attached by its bootstrap hook and
  nothing else: `ProtectSql...attach()` inside a bootstrap hook that runs after it left the table
  unmade in `development` and `test` and unchecked elsewhere, so the ring's load failed with the
  database's own error (`no such table`), never with `leyyo.protect.sql.missing-table`. Now the
  host watches the attaches (`createAttachWatch` of `@leyyo/core`) and gives a late key store the
  same step as it is attached: nothing in a dry run, made in a schema run or where the start makes
  the schema, checked elsewhere. The key store keeps that work (`SqlKeyStore.prepared`), so
  `list`, `insert` and `update` wait for it: the ring that loads right after the attach reads a
  table that exists, or fails with the missing-table error. `prepareLate` (`ready`, `verify`)
  waits for the work begun inside the start and stops the start on its error, as `prepare` does;
  for a key store attached while the application runs the error is logged (`a SQL key store
attached after the start could not be prepared`) and never thrown into the caller of
  `attach()`. The store has no connection of its own (`sqls.get(sql)` at every statement), so a
  SQL connection attached late is the one `SqlHost` opened. The memory check and the load of the
  ring are `@leyyo/protect`'s and unchanged: without a `main` the first load of the ring
  (`ProtectionHost.load`) makes a memory one, so a `main` attached after that hook is refused as
  before (`leyyo.protect.name-taken`) (protect-t141 to protect-t143).
- **An entity key store attached after `EntityKeyStoreHost.order`** (record-39, 2026-12-24; decided
  by proposal (2026-12-24)). The hook only ordered the bootstrap, so `ProtectEntity...attach()`
  inside a bootstrap hook that runs after it left `leyyo_entity_protection_keys` unmade while the ring loaded:
  the late pass of `EntitySchemaHost` comes at `ready`, after `ProtectionHost.load`, and an
  `@leyyo/entity` before 2.0.135 has none. Attached while the application runs, it never got its
  collection. Now the host watches the attaches like `SqlKeyStoreHost` and takes the step of
  `EntitySchemaHost` for the record store of the key store: `entitySchema.apply({ stores,
onlyNew })` where the start makes the schema, `entitySchema.applyEarly()` in a schema task
  (which reads the arguments of the task itself: `--dry-run`, `--step`, `--store`), nothing in
  `staging` and `production`. `list`, `insert` and `update` wait for it. `prepareLate` (`ready`,
  before the pass of `EntitySchemaHost`, and `verify`) stops the start on its error; later the
  error is logged (`an entity key store attached after the start could not be prepared`), never
  thrown into the caller of `attach()`. No check of a missing collection where the start makes no
  schema: a key store attached early has none either, and the read of the ring names the record
  store. A record store still missing one turn after the attach is left to the late pass of
  `EntitySchemaHost` (protect-t144, protect-t145).

## 4. Cryptography

| Part                 | Choice                                                                                |
| -------------------- | ------------------------------------------------------------------------------------- |
| Encryption           | AES-256-GCM, random 96-bit nonce, 128-bit tag (NIST SP 800-38D)                       |
| Data key             | 256 random bits per key of the ring                                                   |
| Message key          | HKDF-SHA256 (RFC 5869): ikm = data key, salt = 128-bit key modifier, info = purposes  |
| Purposes in the info | `leyyo.protect.v1`, then every purpose as a 4-byte length and its UTF-8 bytes         |
| Text form            | base64url without padding (RFC 4648 section 5), safe in cookies, URLs and headers     |
| Signature            | HMAC-SHA256 (RFC 2104) under an HKDF-SHA256 key of the data key and the purposes      |
| Master key           | 256 bits from `PROTECT_MASTER_KEYS`; wraps data keys with AES-256-GCM (or section 8)  |
| Master key id        | 8 bytes of HKDF-SHA256 of the master key (`leyyo.protect.v1.master-id`), base64url    |
| Wrapped key binding  | additional data `leyyo.protect.key.v1\|<id>\|<createdAt>\|<activatesAt>\|<expiresAt>` |

Writing the purposes with their lengths keeps `forPurpose('ab').forPurpose('c')` apart from
`forPurpose('a').forPurpose('bc')`. A nested purpose is a narrower one: its payloads are read only
by the same chain.

## 5. Payload format (version 1)

```
version (1) | key id (4, big-endian) | key modifier (16) | nonce (12) | ciphertext | tag (16)
plaintext = flags (1) | [end, 8 bytes, ms since the epoch, big-endian, when flags = 1] | data
```

- The 33 bytes of the header are the additional authenticated data: the version and the key id
  cannot be changed without failing the tag.
- The end of a time-limited payload is inside the ciphertext: hidden and authenticated.
- The overhead is 50 bytes (header 33, flags 1, tag 16), 58 with an end (8 more), about 67
  characters of base64url (78 with an end).
- The key id lets a payload find its key after any number of rotations.
- As text, a payload and a signature have one spelling (2026-11-27, protect-48): base64url without
  padding whose decoded bytes encode back to the same text. Node's decoder ignores the unused low
  bits of the last character and a trailing lone character, so without the check one payload
  opened under up to 16 texts.

### Signatures (version 1, added 2026-11-18)

For values that must stay readable, such as the path and query of a signed link of
leyyo/server-mono, `Protector.sign(data, { ttlMs | expiresAt })` and `verify(data, signature)`:

```
version (1, 0x81) | key id (4, big-endian) | flags (1) | [end (8), when flags = 1] | mac (32)
mac = HMAC-SHA256(HKDF-SHA256(ikm = data key, no salt, info = leyyo.protect.v1.mac + purposes),
                  header | data)
```

- A MAC, not a payload: the data travels next to the signature, so it is not repeated (51
  characters, 62 with an end). The header is under the MAC, so the key id and the end cannot be
  changed.
- The MAC key differs from every message key: another info (`.mac` after `leyyo.protect.v1`,
  where a purpose's length starts with a zero byte) and no salt. A signature is deterministic for
  the same key, data and end; nothing secret depends on a nonce.
- The version byte has its high bit set, so a signature is never read as a payload or the other
  way round (both fail as `ProtectedPayloadInvalidError`).
- The errors are those of `unprotect`, in the same order: invalid (MAC), unknown key, revoked key,
  expired. The MAC is compared in constant time.

### Blind indexes (added 2026-12-18, protect-45)

For a protected value that must still be found by equality, such as an `@Encrypted` field of
leyyo/entity-mono marked searchable, `Protector.blind(text)` and `blindAll(text)`:

```
version (1, 0x82) | key id (4, big-endian) | mac (32)
mac = HMAC-SHA256(HKDF-SHA256(ikm = data key, no salt, info = leyyo.protect.v1.blind + purposes),
                  data)
```

- Deterministic for the same key, purposes and text, so a store compares it (`eq`, `in`, an
  index) and never holds the text. 50 characters of base64url.
- Its own info (`.blind`), so the key of an index is neither a message key nor a MAC key, and the
  index of a text never equals a signature of it.
- A rotation changes the index of new writes: a query takes `blindAll` (every key not revoked,
  newest first) and looks for any of them; a value indexed under a revoked key is no longer found,
  as its payload no longer opens. The key id in front says which key made an index, so a job can
  index again what an older key made.
- What it leaks: which records share a value (within the purposes; leyyo/entity-mono narrows them
  by the isolation), and so the frequency of values; nothing more without the data key. A value of
  few possible texts (a yes/no, a birth year) is guessed by trying each one under a stolen data
  key, as any keyed hash is; such fields are not made searchable. The full 32-byte MAC is kept: a
  truncated one would hide some equality behind collisions, but would make every query a filter to
  check again.

## 6. Rotation

The defaults are those of ASP.NET (`ProtectSettings`):

| Setting               | Default | Meaning                                                        |
| --------------------- | ------- | -------------------------------------------------------------- |
| `keyLifetimeMs`       | 90 days | how long a key protects new payloads, from its activation      |
| `renewBeforeMs`       | 2 days  | a new key is made when the newest key expires within this time |
| `activationDelayMs`   | 2 days  | a new key waits this long before it becomes the default        |
| `refreshMs`           | 1 hour  | every pod reloads the ring this often                          |
| `unknownKeyRefreshMs` | 10 s    | the shortest wait between reloads asked for by an unknown key  |
| `maxKeys`             | 1000    | the newest keys the ring holds (`prd.6`)                       |
| `unwrapCacheMs`       | 1 day   | how long a key unwrapped by a remote provider is used (8)      |

They must hold `refreshMs < activationDelayMs <= renewBeforeMs < keyLifetimeMs`
(`leyyo.protect.invalid-settings`), so every pod knows a key before it becomes the default.

```
day 0      key 1 made, active at once (the first key of the ring)
day 88     the refresh sees key 1 expire within 2 days: key 2 made, active from day 90
day 88-90  every pod loads key 2 (hourly); key 1 still protects
day 90     key 2 is the default; payloads of key 1 still read
day 178    key 3 made, active from day 180; and so on
```

- The default key is, of the keys that are not revoked and are active (activated, not expired),
  the one activated last, then the highest id: every pod with the same keys picks the same one.
- Without an active key (the next one waits for its activation, e.g. a refresh that came an hour
  late), the key activated last protects after its expiry, with a warning once; past its expiry by
  more than `renewBeforeMs` (the refreshes kept failing) no key protects
  (`ProtectionKeyNotFoundError`, an error logged at most once an hour; protect-50, 2026-12-14), so
  new payloads never go under a key past its lifetime for good. Its payloads still open.
- A ring with no key that protects now (empty, every key revoked or past its grace) gets a key
  active at once, also while the next one waits for its activation (protect-t146, protect-t147;
  2026-12-25).
- `keyRing.revoke(id)` wraps the data key again with the binding of a revoked key, in the write
  that sets `revokedAt` (section 7, "A store that someone may write").
- `keyRing.revoke(id)`: its payloads fail with `ProtectionKeyRevokedError`; when it was the default,
  a key active at once is made.
- Keys are never deleted automatically: an old payload (a remember-me cookie, an encrypted field)
  needs its key. A key that is both expired and revoked, and whose payloads are known to be gone
  (fields rewritten, cookies expired), may be deleted by hand from the store; its payloads then
  fail as an unknown key.

### Master keys

`PROTECT_MASTER_KEYS` lists master keys newest first: the first wraps new keys, every one unwraps.
To rotate: put the new one in front, deploy, call `keyRing.rewrap()` once (it wraps every key again
with the first master key), then remove the old one. A key wrapped by a master key that is no
longer listed is left out of the ring with an error log.

When the store holds keys and none of them unwraps (2026-11-27, protect-49), the load fails with
`leyyo.protect.master-key-mismatch` instead: going on would see no active key and make one at once
under the wrong masters, a fork of the ring whose payloads the other pods, and this pod once the
configuration is corrected, cannot read, while every stored cookie and field fails. The application
does not start; a reload of a running ring keeps the keys it held. Only an empty store gets its
first key on its own. When only some keys fail and one of them is live (not revoked, not expired:
the newest key of a rotation that a pod with a stale master list cannot unwrap, 2026-12-14,
protect-58), the ring still loads the keys it reads, so old payloads open, but makes no key: one
made then would skip the unread key and fork the ring. It logs an error at each refresh instead.

## 7. Threats

Covered:

- A copy of the store, a backup, a cache or a log of the payloads: the data keys are wrapped by the
  master key, which lives only in the secrets of the deployment.
- A client reading or changing a cookie or a token: encrypted and authenticated.
- A payload used for another purpose (a CSRF token as a session cookie, a field of one entity in
  another, one tenant's field in another tenant's record).
- A leaked data key: revoke it; payloads made with it are refused everywhere after the next reload.
- A store that someone may write, `revokedAt` removed: the wrapping says the key is revoked.
- A master key to replace: `rewrap`.

Not covered:

- A process that is broken into: it holds the master key and the data keys in memory. With a
  key management service (section 8) it holds the data keys only, and the right to ask for more.
- A store that someone may write, the record of a revoked key put back as it was before the
  revocation, read by a pod that started after it and has neither the id in
  `PROTECT_REVOKED_KEYS` nor a newer master key: see below.
- A writer of the store refusing service: a damaged or deleted record, or `revokedAt` added to a
  live key, makes its payloads fail. They read nothing and lift nothing with it.
- Moving a protected field between two records of the same entity and tenant: the record id is not
  part of the purpose (todo).
- Replay: a payload stays valid until its end; one-time tokens need a record of their own use.
  The record holds a hash of the decoded bytes (`Buffer.from(token, 'base64url')`), not the text;
  only the canonical text opens, but a record keyed on bytes stays right whatever the encoding.
- Traffic analysis: the length of a payload follows the length of its value.

### A store that someone may write (2026-12-23, protect-3)

The attacker changes records of the key store at will, and kept copies of older records. They
have no master key, cannot change the configuration of the pods (`PROTECT_*`) and are not inside
a pod. The goal: a revoked key is never read as live again.

- The binding of a wrapped key is `leyyo.protect.key.v1|id|createdAt|activatesAt|expiresAt`, and
  for a revoked key the same with `|revoked` at its end. `revoke` wraps the key again with the
  second one, with the master key that wrapped it. A load tries the first binding, then the
  second: the one that opens says whether the key is revoked, whatever `revokedAt` says. A sealed
  key without `revokedAt` is revoked and reported (`revoked-at-removed`).
- `revokedAt` alone, on a key with the first binding, still revokes: a key revoked by an older
  version, a `rewrap` of another pod that crossed a revocation, or a writer of the store, who
  can refuse service anyway. `rewrap` seals such a key. Only the fact is bound, not the date or
  the reason: a removed date could not be checked against anything.
- Why this is not enough: the record of before the revocation (plain binding, no `revokedAt`) was
  made by the master key and is valid for good. A MAC of `revokedAt`, a signed list of revoked
  ids or a counter in the store do not help either: whoever writes the store puts the older list
  or counter back with the record. A rollback of the whole store is, to a pod that only has the
  master key, the store as it was. So something outside the store must say that time moved on.
- The anchors, each out of the attacker's reach:
  1. The memory of a running pod: a key it has seen revoked stays revoked until it ends.
  2. `PROTECT_REVOKED_KEYS` (`ProtectConfig.revokedKeys`): the ids of revoked keys, kept with the
     master keys. A listed key is revoked whatever the store says. It is a list of ids and not a
     counter, because a counter only says that some revocation is missing, not which key to
     refuse. The operator adds the id after a revocation; nothing else is asked of them.
  3. A new master key (`rewrap`, old one removed): every older record stops unwrapping. The
     heaviest of the three, and the only one that needs no list.
- A key that an anchor knows as revoked while its record says live is revoked and reported
  (`record-put-back`): an error log at every load, `keyRing.tampered`, and
  `ProtectionKeyTamperedError` (a `ProtectionKeyRevokedError`) for its payloads. The load does not
  fail for it: stopping the application would hand the writer of the store a switch.
- What stays open: between a revocation and the deploy of its id (or of a new master key), a pod
  that starts after the record was put back reads the key as live (protect-t91).
- **The entity key store lists by keyset** (2026-12-23, todo record-60 of leyyo/common-mono;
  decided by proposal, by the session that works the todo, not by the user yet).
  `EntityKeyStore.list` read its pages by offset in the order of the ids. The ring only adds
  keys, each with the next id, so nothing it does moves a key between two pages; a key record
  removed in the database while a ring loads does, and the offset then passes one key: its
  payloads fail as an unknown key until the next load, and `max + 1` of a new key may miss the
  highest id (the insert is refused, not doubled). Each page is read after the last id of the
  page before now (`id > last`, a condition of the list, so the range of `@leyyo/entity` stays;
  protect-t133). `SqlKeyStore.list` is one query and has no pages; the master key providers list
  nothing.

## 8. Master keys in a key management service (2026-12-23, protect-1)

Until 2026-12-23 this section said why not: a KMS costs an account, a call per unwrap and a
network dependency at start, and the master key of the config protects the store at rest as well.
What a KMS adds is that the master key never enters the process and every use of it is logged by
the service. The user asked for it on 2026-11-18 (AWS KMS, Google Cloud KMS, Azure Key Vault,
Vault Transit, a driver package each, chosen per application); built on 2026-12-23. The decisions
below were taken while building it, by Claude, unless a line says otherwise.

### The contract

One contract in the base, `MasterKeyProvider`; the key ring knows nothing else of a service.

```ts
interface WrappedDataKey {
  masterId: string;
  wrapped: string;
} // what a store keeps
interface MasterKeyProvider {
  readonly name: string; // 'env', 'aws-kms', ...
  readonly isRemote: boolean; // a network call: the ring caches what it unwrapped
  owns(masterId: string): boolean;
  wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey>;
  unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined>;
}
```

- **The stored keys keep their format** (the user, 2026-11-18): `masterId` is
  `<provider name>:<key of the service, with the version that wrapped>`, `wrapped` is the text the
  provider made, at most 255 and 2000 characters (the columns of `@leyyo/protect-sql`). Payloads,
  signatures and blind indexes do not change at all.
- **The binding is given to the provider, and the provider must authenticate it.** It is the
  string of section 7 (`leyyo.protect.key.v1|id|createdAt|activatesAt|expiresAt`, `|revoked` at
  its end for a revoked key), unchanged. The ring still tries the two bindings and the one that
  opens says whether the key is revoked, so the revocation sealed in the wrapping (protect-3)
  holds with every provider. A provider must also make sure that only the service's key makes a
  wrapping: with the master keys of the config both follow from AES-GCM; with a service they are
  two demands (see Azure below).
- **`unwrap` answers `undefined` only for "this wrapping does not open with this binding and this
  key"**, as the service says it. Everything else throws. The two must not be mixed up in either
  direction: an outage read as "does not open" would drop keys from the ring, and a changed record
  that throws would let a writer of the store stop every pod (section 7 gives them no such
  switch). Where a service does not tell the two apart cleanly, the driver says which answers it
  reads as which (below).
- **The master keys of the config are the default provider** (`env`, `EnvMasterKeyProvider`): what
  the key ring did itself before. Nothing changes for an application without a service; its master
  ids stay the 8 bytes of HKDF. `PROTECT_MASTER_KEYS` may be empty once another provider wraps;
  `leyyo.protect.no-master-key` is thrown only while `env` is the one that wraps.
- **One provider wraps** (`masterKeys.use(provider)`, once; a second is
  `leyyo.protect.master-keys-set`). Every provider unwraps what it owns: the wrapping one, the
  ones added with `{ isUnwrapOnly: true }`, and `env` last. So moving from the config to a
  service, or from one service to another, is the master key rotation of section 6: set the new
  one, `keyRing.rewrap()`, remove the old one.
- **A revocation stays with its wrapping key** (`stayWith`): `revoke` seals with the key that
  wrapped, as before; only `rewrap` moves a key. A service that cannot wrap with an older version
  (Cloud KMS) answers with the newest version of the same key.

### Rotation

A service rotates its key by adding a version. The version that wrapped is in the master id of
the stored key, and the provider unwraps with it for as long as the service keeps it. New keys of
the ring are wrapped by the newest version. `keyRing.rewrap()` asks the wrapping provider to wrap
every key again and writes the ones whose master id changed (and the revoked ones not sealed yet),
so after it the old version can be disabled. It costs one wrap per key of the ring per call, also
when nothing moves: the provider is the only one who knows which version is the newest.

| Service          | Master id                                 | After a rotation in the service                             |
| ---------------- | ----------------------------------------- | ----------------------------------------------------------- |
| AWS KMS          | `aws-kms:<key ARN>`                       | nothing: KMS keeps every version behind the ARN             |
| Google Cloud KMS | `gcp-kms:<name of the key version>`       | `rewrap` moves to the primary version                       |
| Azure Key Vault  | `azure-key-vault:<id of the key version>` | `rewrap` moves to the newest version                        |
| Vault Transit    | `vault-transit:<mount>/<key>:v<version>`  | `rewrap` moves; then `min_decryption_version` may be raised |

### Unwrapped keys in memory, for a bounded time

- A data key is unwrapped into the memory of the pod and nowhere else: no file, no cache server,
  no log. That was so before; with a service the question is how long a pod may go on without
  asking it again.
- `ProtectSettings.unwrapCacheMs`, one day by default, only for a remote provider. A load (every
  `refreshMs`, an hour) asks the service again for a key once **half** of the time has passed
  since it last answered, or when the stored record changed (another `masterId`, `wrapped` or
  times); otherwise it reuses what it holds. A key the service has not unwrapped again within the
  **whole** time is not used any more: `find`, `current` and `readable` leave it out, its payloads
  fail with `ProtectionKeyNotFoundError`, and an error is logged at most once an hour. So an
  access withdrawn in the service (a disabled key, a removed grant) holds on every pod within a
  day, and an outage shorter than half a day is not noticed by the users.
- `2 * refreshMs <= unwrapCacheMs` (`leyyo.protect.invalid-settings`): at least one load falls
  into the second half.
- Calls: one per key at the start of a pod (two for a key whose record says the other thing than
  its wrapping), then one per key per half day. A key this pod wrapped itself is not unwrapped.
- A shorter time was weighed: it follows a withdrawn access sooner, but turns every outage of the
  service of that length into failed logins. The data key cache of the AWS Encryption SDK makes
  its user set a maximum age in the same way; here it has a default of one day and is a setting.
- Node cannot wipe memory for sure: a data key that is no longer held is left to the garbage
  collector, as the master keys of the config always were.

### When the service cannot be used

- Unreachable, a timeout, throttled, access denied, the key disabled or gone: the provider throws
  `MasterKeyUnavailableError`, a `ServiceUnavailableError` of `@leyyo/core` (503), the org's error
  for an unavailable dependency. One class for all of them: the ring does the same for each, and
  `reason` tells them apart for the operator.
- A load that meets it fails as a whole and the ring keeps what it held (as with a store that is
  down), for at most `unwrapCacheMs`. A starting application does not start.
- **Never another key.** The ring does not try `PROTECT_MASTER_KEYS` or another provider for a key
  that a service owns, and it makes no key: a key made under another master while the service is
  away would fork the ring, the reason of `master-key-mismatch` and protect-58.
- `revoke` while the service is down still writes `revokedAt`, which revokes on its own, and logs
  that the revocation is not sealed; `rewrap` seals it later. A leaked key is never left live
  because a service is down. The key that replaces a revoked default cannot be made then, and the
  call fails with the error after the revocation is written.
- A `DeveloperError` of a driver (an HTTP client that is not attached) stays what it is.

### No key material in logs or errors

`MasterKeyUnavailableError` carries the provider, the master id, the operation, and of what the
service threw only its name and a status (`reason`, `serviceStatus`). The error of the service is
**not** attached as a cause: a request to wrap carries the data key, and an SDK or an HTTP client
may keep the request on its error. Master ids are names of keys in a service (an ARN, a resource
name), not secrets. The binding holds the id and the times of a key; it appears in the audit log
of the service (CloudTrail writes the encryption context in clear).

### The drivers

Each takes the client of the application, with its credentials, as the secret stores of
leyyo/app-mono do (`config-aws`, `config-gcp`, `config-azure`, `config-vault`); the SDK is a
dependency of the driver only.

- **AWS KMS** (`@aws-sdk/client-kms`, `Encrypt` / `Decrypt` of a symmetric key). The binding is
  the encryption context `{ 'leyyo.protect.binding': binding }`, which KMS authenticates. The key
  is given by its ARN; an alias is refused, and `Decrypt` always names its key, so the ciphertext
  cannot choose another one. "Does not open": `InvalidCiphertextException`,
  `IncorrectKeyException`.
- **Google Cloud KMS** (`@google-cloud/kms`, `encrypt` / `decrypt`). The binding is the
  `additionalAuthenticatedData`. `encrypt` names the version it used; `decrypt` takes the key and
  finds the version itself. "Does not open": gRPC `INVALID_ARGUMENT`, which the service also
  answers for a malformed request; read as "does not open", a wrong setup ends in
  `master-key-mismatch` and never in a new key.
- **Vault Transit, OpenBao** (HTTP through a named client of `@leyyo/http`). The binding is the
  `associated_data` of the AEAD. An old server ignores the field without a word and would bind
  nothing, so the first wrap of a process opens what it made with another binding and refuses to
  go on when that works (`leyyo.protect.vault.binding-ignored`). "Does not open": a 400 of
  `decrypt`, and a ciphertext whose version is not the one of the master id, which is not sent.
  Not every 400 of `decrypt`, though (2026-12-23, seen on a real Vault): `encryption key not
found` (the transit key is gone) and the answers for a derived key or a key without associated
  data are about the key, and are `MasterKeyUnavailableError` (`key-not-found`, `key-unusable`).
  The key of a master id is always one of the configured names, so a writer of the store cannot
  bring these answers about; read as "does not open" they would show every stored key as
  tampered with after an operator's mistake. The answers are told apart by the text of the
  server's `errors`, since the status is 400 for all of them (a decision of the agent that ran
  protect-115, not the user's).
- **Azure Key Vault** (`@azure/keyvault-keys`, an RSA key). The one service without additional
  data: `wrapKey` (RSA-OAEP-256) binds nothing, and the public key wraps, so a wrapping made with
  it alone would let a writer of the store put in a key of their own, which the master keys of the
  config never allowed. The binding is built on top: a random 256-bit key wraps the data key with
  AES-256-GCM and the binding as additional data, Key Vault wraps that key, and Key Vault signs
  (`PS256`) a hash of the key version, the binding and both wrappings. An unwrap verifies first.
  The private key is needed for the signature, so the two demands of the contract hold. The same
  RSA key wraps and signs; NIST SP 800-57 prefers a key per use, which here would be two keys to
  rotate together for one master id. Not built: the AES keys of Managed HSM, whose `A256GCM` takes
  additional data and would need none of this; nothing here could check their API.

### What was verified, and what was not (2026-12-23)

- **Vault Transit: on a real server** (protect-115, the same day): `ly-vault` of
  leyyo/docker-compose, HashiCorp Vault 2.2.3 in dev mode (protect-t116 to protect-t120). The
  paths, the fields, the ciphertext form, `key_version`, the rotation and
  `min_decryption_version` were as assumed, and Vault authenticates `associated_data` (it answers
  `cipher: message authentication failed` for another binding and for none). What the server
  showed that the fake had not: a deleted key answers 400 like a bad ciphertext (fixed, see the
  driver above); `encrypt` with a token that may create makes a missing key (the README now asks
  for `update` alone); a key without associated data is refused by the server at `encrypt`, so on
  a current server the probe of the first wrap never fires, and it stays for old servers and is
  tested on the fake. Not tried: OpenBao, a sealed server, a renewed token.
- **AWS KMS: still on the fake.** `kms` was added to the `SERVICES` of `ly-localstack`, but the
  LocalStack image asks for an account token at start (`LOCALSTACK_AUTH_TOKEN`) and stops
  without one, so nothing ran against it.
- **Cloud KMS, Key Vault: still on the fakes.** There is no emulator of either and no account
  (the `acc` level of the to-do list).

The fakes hold what the drivers assume of each service (the fields, the error names and codes
above), so they prove the contract, the binding and the key ring on top, not the services. The
sibling drivers were read again for the defect found on Vault (a missing key read as "does not
open"): AWS reads only `InvalidCiphertextException` and `IncorrectKeyException` so, Cloud KMS only
`INVALID_ARGUMENT` (a missing key is `NOT_FOUND`), Key Vault only a signature that does not
verify; none of them has it, as far as their fakes and documents say. The four packages are
`experimental`, and each README says so.

## 9. Extension points (`prd.2`)

- `ProtectionKeyStore`: any store of the keys (a class of the application).
- `MasterKeyProvider`: where the master keys live (`masterKeys.use`): the four services of
  section 8, or a class of the application for another one (an HSM, a secrets operator).
- `keyRing.onChange(listener)`: tell other pods, count keys, alert on a revocation.
- `ProtectSettings`: the rotation times, changeable in the settings files.
- `dataProtection.forPurpose`: every package and application chooses its own purposes.
