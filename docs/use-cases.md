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

**protect-u81** protect-t73, protect-t74, protect-t75, protect-t76, protect-t77, protect-t80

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
