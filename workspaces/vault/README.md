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

                            ░██   ░██
                            ░██   ░██
░██    ░██░██████ ░██    ░██░██░████████
░██    ░██     ░██░██    ░██░██   ░██
 ░██  ░██ ░███████░██    ░██░██   ░██
  ░██░██ ░██   ░██░██   ░███░██   ░██
   ░███   ░█████░██░█████░██░██    ░████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 master-key
🟩 vault
🟩 openbao
🟩 transit
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental — may change in any release.

# @leyyo/protect-vault

The transit engine of HashiCorp Vault or OpenBao as the master key provider of `@leyyo/protect`:
the data keys of the key ring are wrapped and unwrapped by a transit key instead of
`PROTECT_MASTER_KEYS`, so the master key stays on the server and every use of it is in its
audit device.

## Install

```sh
npm i @leyyo/protect-vault @leyyo/protect @leyyo/http @leyyo/core
```

## Use

```ts
import { HttpClient } from '@leyyo/http';
import { masterKeys } from '@leyyo/protect';
import { VaultMasterKeyProvider } from '@leyyo/protect-vault';

new HttpClient({
  name: 'vault',
  baseUrl: 'https://vault.internal:8200',
  timeoutMs: 2000,
  headers: { 'X-Vault-Token': token }, // or a signer that reads a renewed token
}).attach();
masterKeys.use(new VaultMasterKeyProvider({ client: 'vault', key: 'shop-protect' }));
```

Once, at startup, before `lifecycle.start()`. The key is made once
(`vault write transit/keys/shop-protect type=aes256-gcm96`), and the policy of the token allows
`update` on `transit/encrypt/shop-protect` and `transit/decrypt/shop-protect`, and nothing more:
with `create` as well, `encrypt` makes a key that is not there, so a mistyped name would wrap the
data keys with a new key nobody set up (protect-t119).

- **The binding is the `associated_data`** of `encrypt` and `decrypt`: the id and the times of the
  key, and `|revoked` for a revoked one. The AEAD authenticates it, so a wrapping opens only with
  the binding it was made with (protect-t112). Only the key types `aes256-gcm96`, `aes128-gcm96`
  and `chacha20-poly1305` take it; derived and convergent keys are not supported.
- **A server that ignores `associated_data` is refused.** An old server would drop the field and
  bind nothing, silently. The first wrap of a process therefore opens what it made with another
  binding, and stops with `leyyo.protect.vault.binding-ignored` when that works (protect-t112).
- **The master id** of a stored key is `vault-transit:<mount>/<key>:v<version>`. After
  `vault write -f transit/keys/<key>/rotate` new keys are wrapped by the new version, older
  versions still unwrap down to `min_decryption_version`, `keyRing.rewrap()` moves every key to
  the newest one, and a revocation is sealed with the version the key has (`key_version`)
  (protect-t112). Raise `min_decryption_version` only after the `rewrap`.
- **Another key**: the new name in `key`, the old one in `oldKeys`, deploy, `keyRing.rewrap()`,
  remove the old one. `mount` names another mount than `transit`. **From `PROTECT_MASTER_KEYS`**:
  set the provider, keep the variable, deploy, `keyRing.rewrap()`, remove the variable.
- A 400 of `decrypt` means "does not open" (the tag fails, the text is no ciphertext, its version
  is below `min_decryption_version` or above the newest); a ciphertext of another version than
  the master id names is not sent at all. Every other failure (sealed, 403, 404, 429, 5xx, the
  network, a timeout) is a `MasterKeyUnavailableError` (protect-t112).
- Two 400s of `decrypt` are about the key and not the ciphertext, and are a
  `MasterKeyUnavailableError` too: the transit key is gone (`reason: 'key-not-found'`, the
  server's `encryption key not found`), or it is of a kind that cannot open the wrapping, a
  derived key or one without associated data such as `rsa-2048` (`reason: 'key-unusable'`). Read
  as "does not open", a deleted key would show every stored key as tampered with (protect-t118,
  protect-t119).

## Verified on

HashiCorp Vault 2.2.3 in dev mode, the `ly-vault` container of leyyo/docker-compose (2026-12-23):
wrap and unwrap with the binding as the server's `associated_data` (protect-t116), a rotated key,
`key_version` and `min_decryption_version` (protect-t117), the probe of the first wrap and the
keys the server refuses (protect-t118), a deleted key, a missing mount and a refused token
(protect-t119), and the key ring on it with a sealed revocation and `rewrap` (protect-t120). These
tests run when `PROTECT_VAULT_URL` and `PROTECT_VAULT_TOKEN` are set (keys of the tests only; the
catalog's README, `vault`) and are skipped otherwise; they make transit keys of their own and
delete them.

Also on a fake of the HTTP API behind the memory provider of `@leyyo/http` that encrypts for real
(protect-t112), for what a real server does not do: a server that ignores `associated_data`
(`leyyo.protect.vault.binding-ignored`; Vault 2.2 authenticates it and refuses the field for a key
without it), and 429 and 5xx answers. Not tried on OpenBao. The package stays `experimental`
until an application ran on it.

## What the key ring does with it

The same as with every master key provider of `@leyyo/protect` (its README, "Master keys in a key
management service"): the unwrapped data keys live in memory only, the service is asked again
after half of `ProtectSettings.unwrapCacheMs` (a day) and a key it has not confirmed within the
whole time is not used (protect-t103, protect-t105). A call that fails is a
`MasterKeyUnavailableError` (503) that names the provider, the key and what the service said,
without key material (protect-t108); the ring then keeps to the keys it holds, takes no other
master key and makes no key (protect-t104).
