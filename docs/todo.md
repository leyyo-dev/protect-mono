# Todo

## Keys

- [1][mid] Add master keys in a KMS: AWS KMS, Google Cloud KMS, Azure Key Vault and Vault Transit
  wrap and unwrap the data keys instead of `PROTECT_MASTER_KEYS` (the user, 2026-11-18), one driver
  package each (`@leyyo/protect-aws`, ...), chosen per application; the stored keys keep their
  format with the KMS key in `masterId`. See `design.md` section 8.
- [2][low] Tell the other pods of a new or revoked key through a broker (`keyRing.onChange` to
  publish, a broadcast consumer that calls `keyRing.refresh()`), so a revocation reaches every pod
  at once instead of within `refreshMs`.
- [3][low] Authenticate the revocation in the store (a MAC of `revokedAt` by the master key), so
  someone who may write the store cannot lift a revocation.
- [4][nth] Purge keys that are expired and revoked for a set time (`keyRing.purge(before)`),
  with a report of what it would delete first.

## Users

- [5][low] Bind an `@Encrypted` field of leyyo/entity-mono to its record id too (a nested purpose),
  so a payload cannot be moved between two records of the same tenant; needs a migration of the
  stored values.
- [6][low] Encrypt the stored values of a field that becomes `@Encrypted` (a bulk job like
  `upgradeStored` of `@leyyo/entity`); until then such records fail to read.
- [7][nth] One-time tokens: a payload that is refused after its first use (a record of used ids
  until their end).
