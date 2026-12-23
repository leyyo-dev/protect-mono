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

The key store is attached as every store of an area is (common-mono `docs/stores.md`):
`ProtectEntity.create().configure({ store: 'main' }).attach()`, or `dataProtection.attach(name,
store)` for a store of the application; the key ring reads `main`. Without one, `main` is a memory
store (`MemoryKeyStore`, also offered by `@leyyo/protect/testing`): a developer warning in
`development` and `test`, refused elsewhere unless a reason is given (`memory: { reason }`,
`PROTECT_MEMORY_REASON`), since its keys are gone with the pod, and with them every payload
protected with them. The record store is a package of its own (`prd.5.2`):
`@leyyo/protect` stays free of `@leyyo/entity`, so an application that keeps its keys elsewhere (a
store of its own, later a KMS) loads no entity code.

## 3. Decisions

By the user, 2026-11-18:

1. A monorepo of its own, `leyyo/protect-mono`.
2. The data keys live in a store, encrypted at rest with a master key from the config
   (`PROTECT_MASTER_KEYS`, a secret). KMS master keys come later (`todo.md`).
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

## 4. Cryptography

| Part                 | Choice                                                                                |
| -------------------- | ------------------------------------------------------------------------------------- |
| Encryption           | AES-256-GCM, random 96-bit nonce, 128-bit tag (NIST SP 800-38D)                       |
| Data key             | 256 random bits per key of the ring                                                   |
| Message key          | HKDF-SHA256 (RFC 5869): ikm = data key, salt = 128-bit key modifier, info = purposes  |
| Purposes in the info | `leyyo.protect.v1`, then every purpose as a 4-byte length and its UTF-8 bytes         |
| Text form            | base64url without padding (RFC 4648 section 5), safe in cookies, URLs and headers     |
| Signature            | HMAC-SHA256 (RFC 2104) under an HKDF-SHA256 key of the data key and the purposes      |
| Master key           | 256 bits from `PROTECT_MASTER_KEYS`; wraps data keys with AES-256-GCM                 |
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
- A ring with no usable key (empty, every key expired or revoked) gets a key active at once.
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

- A process that is broken into: it holds the master key and the data keys in memory.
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

## 8. Why not a KMS now (2026-11-18)

A KMS (AWS KMS, Google Cloud KMS, Azure Key Vault, Vault Transit) keeps the master key outside the
process and logs its use. It costs an account, a call per key unwrap and a network dependency at
start, and differs per cloud. The master key from the config gives the same protection at rest for
the store, and the wrapping already has its seam (the master key id), so a KMS driver adds a way to
wrap and unwrap without changing payloads or stores. It is in `todo.md`.

## 9. Extension points (`prd.2`)

- `ProtectionKeyStore`: any store of the keys (a class of the application, a KMS-backed store).
- `keyRing.onChange(listener)`: tell other pods, count keys, alert on a revocation.
- `ProtectSettings`: the rotation times, changeable in the settings files.
- `dataProtection.forPurpose`: every package and application chooses its own purposes.
