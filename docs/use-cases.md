# Use cases

The stories behind the features of leyyo/protect-mono: the situation, what NestJS does, what
Leyyo offers and what it brings. The samples are listed in `docs/samples.md` of
leyyo/samples-mono.

## Keeping a session cookie and a customer's IBAN unreadable, with keys that rotate (2026-11-18)

**Situation.** A shop keeps its session id in a cookie and its customers' IBANs in its database.
A cookie must not be readable or changeable by the browser; an IBAN must not be readable by
whoever gets a backup or the cache; one tenant's IBAN must never be readable in another tenant's
record. The keys must rotate without logging everyone out or losing old records, and every pod of
the service must use the same keys.

**In NestJS.** No help: `cookie-parser` signs with a list of secrets (readable values, one HMAC),
fields get TypeORM transformers with one key from an environment variable, forever. Rotation,
purposes, a store shared by the pods, revocation and expiry are written by every team, if at all.

**What Leyyo offers.** `@leyyo/protect`: protectors by purpose over a key ring kept in the
application's record store and wrapped by a master key from its secrets. The cookies of
leyyo/caller-mono and the `@Encrypted` fields of leyyo/entity-mono use it as soon as it is set up.

```ts
// Once, where the stores are set up; PROTECT_MASTER_KEYS comes from the secrets.
ProtectEntity.create().configure({ store: 'main' }).attach();

// Cookies and CSRF tokens of @leyyo/caller-cookie and @leyyo/caller-csrf are now encrypted.
cookieJar.setSigned(ctx, 'sid', sessionId);

// A field stored encrypted, per tenant.
@Entity('velo.billing.Customer', { isolation: ['tenant'] })
class Customer {
  @Field('leyyo.core.PlainText')
  @Encrypted()
  iban!: string;
}

// Any value of the application, with an end.
const link = dataProtection.forPurpose('velo.account.reset-link').protect(userId, {
  ttlMs: 900_000,
});
```

**What it brings.**

- AES-256-GCM with a key per message, base64url payloads; a changed payload is always detected.
- A key lives 90 days, the next one is made 2 days before and used after every pod has it; old
  cookies and fields keep reading.
- Purposes keep payloads apart: a CSRF token is no session cookie, one tenant's IBAN is no other
  tenant's.
- `keyRing.revoke(id)` for a leaked key, `keyRing.rewrap()` for a new master key.
- Time-limited payloads (`ttlMs`, `expiresAt`) with their own error.
- Tested without containers: `dataProtection.attachMemory()`.

**protect-u8**

**protect-e55** protect-t53 — A one-time reset link recorded as used is sent again with its last character changed: Leyyo opens only the one canonical base64url text of a payload or a signature, so the other spellings of the same bytes fail as invalid instead of opening a second time past a record kept by the text; in NestJS a token decoded with `Buffer.from(text, 'base64url')` opens under every spelling

**protect-d56** protect-t54, protect-t27 — A staging master key deployed to production, or the old master removed before `keyRing.rewrap()`: Leyyo refuses to start when no stored key unwraps (`leyyo.protect.master-key-mismatch`) and makes a first key only for an empty store, instead of quietly making a key of its own that the other pods cannot read while every stored cookie and field fails; in NestJS the key is one environment variable and a wrong one is found when decryption fails

## Keeping the keys of the ring in the SQL database of the service (2026-12-18)

**Situation.** A service keeps its data in PostgreSQL (or MySQL, SQL Server, Oracle) through
`@leyyo/sql` and has no record store of `@leyyo/entity`; its data protection keys should live in
the same database, made by the same deploy step as its other tables.

**In NestJS.** ASP.NET's Data Protection has `PersistKeysToDbContext`; NestJS has nothing like it,
so a service writes a table, a repository and the startup order by hand, and two pods that make
the first key at once may both write one.

**What Leyyo offers.** `ProtectSql.create().configure({ sql: 'main' }).attach()` of
`@leyyo/protect-sql`: one row per key in `leyyo_protection_keys`, made by the schema step `protect`
of `leyyo run core.schema` (or at start in development), ordered after the SQL connections and
before the ring loads. Two pods that make a key at once collide on the primary key and one of them
loads the other's; a missing table outside development stops the start with a developer error that
names the deploy step.

**protect-u81** protect-t73, protect-t74, protect-t75, protect-t76, protect-t77, protect-t80,
protect-t127, protect-t128, protect-t129

## Finding a customer by an e-mail address that is stored encrypted (2026-12-18, protect-45)

**Situation.** A CRM keeps the e-mail address and the national id of a customer encrypted, but the
support desk finds a customer by typing one of them in, and a sign-up refuses an address that is
taken.

**In NestJS.** Nothing built in: an application adds a hash column by hand (often an unkeyed
SHA-256, which anyone with the table reverses by trying the addresses they know) and keeps it in
step with the encrypted column and the key rotation itself.

**What Leyyo offers.** `protector.blind(text)` of `@leyyo/protect`: an HMAC-SHA256 under a key of
the same ring, narrowed by the same purposes as the payload, so the index of one tenant or field
never matches another's; `blindAll(text)` gives the index under every key not revoked, so a query
still finds the records indexed before a rotation. On `@leyyo/entity`,
`@Encrypted({ isSearchable: true })` writes it next to the payload and turns `eq` and `in` filters
of the field into it.

**What it brings.**

- Equality search on a value the store never holds in clear, with the keys, the rotation and the
  revocation of the ring that already protects it.
- A stolen table alone gives no address back: without the data key an index cannot be tried.
- Its leak is stated: equal values have equal indexes, so their frequency shows.

**protect-u86** protect-t83, protect-t84, protect-t85

## A leaked key stays revoked, also when someone can write the key table (2026-12-23, protect-3)

**Situation.** A data key of a bank's customer portal leaked in a heap dump and was revoked. The
attacker who has the key also got write access to the database through an injection in a report
tool: they cannot read the master key, which lives in the secrets of the deployment, but they can
change the key table, and they kept last week's backup of it. If they clear `revoked_at`, or put
last week's row back, the forged session cookies they made with the leaked key work again.

**In NestJS.** Nothing built in. A hand-made key table trusts its `revoked` column; the usual
advice is "nobody may write that table", which is the assumption that just failed.

**What Leyyo offers.** `keyRing.revoke(id)` of `@leyyo/protect` wraps the data key again in the
same write, with a wrapping that says "revoked" and that only the master key makes: a cleared
`revokedAt` changes nothing. Against the old row put back, the id goes into
`PROTECT_REVOKED_KEYS`, next to the master keys; a running pod also remembers every revocation it
saw. A lifted revocation is logged, listed in `keyRing.tampered`, and its payloads fail with
`ProtectionKeyTamperedError`.

**What it brings.**

- A revocation that does not depend on who may write the key store.
- The break-in shows: tampering has its own error class and log line, and the application keeps
  running, so the writer of the table gets no off switch.
- The limit is stated: without the id in `PROTECT_REVOKED_KEYS` (or a new master key), a pod that
  starts after the old row was put back reads the key as live.

**protect-u97** protect-t87, protect-t88, protect-t89, protect-t90, protect-t91, protect-t92,
protect-t93, protect-t94, protect-t95, protect-t96

## The master key stays in the cloud's key service (2026-12-23, protect-1)

**Situation.** A payment company's auditor asks where the key lives that protects the session
cookies and the encrypted card-holder fields, and who used it last month. Today it is an
environment variable of every pod: everyone who can read the deployment's secrets has it, a heap
dump has it, and nobody can say when it was used. The company already has AWS KMS, with its
access rules and CloudTrail.

**In NestJS.** Nothing built in. A team calls the KMS SDK by hand around its own `crypto` code:
which context binds a wrapped key to its record, what happens to the cached key when KMS is down,
and how a KMS rotation reaches the stored keys are decided once per project, usually not at all.

**What Leyyo offers.** One line at startup,
`masterKeys.use(new AwsMasterKeyProvider({ client: new KMSClient(), key: '<key ARN>' }))` of
`@leyyo/protect-aws` (or `@leyyo/protect-gcp`, `@leyyo/protect-azure`, `@leyyo/protect-vault`):
the data keys of the key ring are wrapped and unwrapped by the service, bound to their id, their
times and their revocation. `PROTECT_MASTER_KEYS` stays until `keyRing.rewrap()` moved every key,
then goes. Cookies, tokens, encrypted fields and the key table keep their format.

**What it brings.**

- The master key never enters a pod, and the service's own log answers the auditor.
- A revocation still cannot be lifted by someone who writes the key table: the service
  authenticates the binding (on Azure Key Vault, whose RSA wrap binds nothing, the wrapping is
  signed by the vault key).
- A rotation in the service needs one `keyRing.rewrap()`, or nothing on AWS.
- The limit is stated: the Vault driver ran against a real server (below); the other three
  were tested on fakes of their clients, not yet on the services.

**protect-u113** protect-t99, protect-t100, protect-t101, protect-t102, protect-t109, protect-t110,
protect-t111, protect-t112

## The transit key was deleted by mistake (2026-12-23, protect-115)

**Situation.** At a logistics company an operator cleans up the transit keys of a staging mount
and deletes the one of production with them. The next pods that start cannot open any data key.
The on-call engineer has to learn in the first minute whether the key table was changed by an
attacker or the key service lost its key: the two need opposite answers.

**In NestJS.** Hand-made: the Vault client answers 400 for a deleted key as it does for a wrong
ciphertext, and the code that wraps `decrypt` reports both as "cannot decrypt".

**What Leyyo offers.** `@leyyo/protect-vault` reads the answer of the server: a wrapping that
does not open with its binding is a key that was tampered with (`keyRing.tampered`,
`ProtectionKeyTamperedError`), while a transit key that is gone, or of a kind that cannot open
it, is a `MasterKeyUnavailableError` (503) with `reason: 'key-not-found'` or `'key-unusable'` and
the master id. Running pods go on with the keys they hold, for at most
`ProtectSettings.unwrapCacheMs`. It was run against a real Vault, with its own rotation and
`min_decryption_version`, not only a fake.

**What it brings.**

- A lost key of the service raises an availability alarm that names the key, not a security
  alarm on every stored key.
- The time the running pods keep working is the time to restore the transit key from a backup.
- The README names the policy that keeps a mistyped key name from making a new key.

**protect-u126** protect-t116, protect-t117, protect-t118, protect-t119, protect-t120

## The key service is down, or its access is withdrawn (2026-12-23, protect-1)

**Situation.** At a hospital group the cloud's key service is throttled for forty minutes during
a regional incident; patients are logged in, and new pods start because of the load. A month
later a contractor's cluster must lose its access at once: the security team disables its grant
on the key and wants to know when that cluster stops reading patient data.

**In NestJS.** Hand-made: either the unwrapped key is cached for the life of the process (the
outage is survived, but a withdrawn access never takes effect), or every request calls the key
service (the access follows at once, and every incident of the service is an outage of the
application). Some fall back to a key from the environment, which is the key the KMS was bought
to get rid of.

**What Leyyo offers.** The key ring of `@leyyo/protect` keeps an unwrapped data key in memory
only, asks the service again after half of `ProtectSettings.unwrapCacheMs` (a day) and stops
using a key the service has not confirmed within the whole time. A call that fails is a
`MasterKeyUnavailableError` (503) that names the provider and the key, never key material: a
running pod goes on with what it holds, a new pod does not start, and no key is made or taken
from elsewhere meanwhile. A key can still be revoked during the outage.

**What it brings.**

- An outage of the key service of hours is not seen by the users of running pods.
- A withdrawn access holds everywhere within a day, a number the security team can set.
- No silent fallback to a weaker key, and no second key ring born in an incident.

**protect-u114** protect-t103, protect-t104, protect-t105, protect-t106, protect-t107, protect-t108
