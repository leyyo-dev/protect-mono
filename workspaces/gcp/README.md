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

 ░████████ ░███████ ░████████
░██    ░██░██    ░██░██    ░██
░██    ░██░██       ░██    ░██
░██   ░███░██    ░██░███   ░██
 ░█████░██ ░███████ ░██░█████
       ░██          ░██
 ░███████           ░██
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 master-key
🟩 gcp
🟩 cloud-kms
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental — may change in any release.

# @leyyo/protect-gcp

Google Cloud KMS as the master key provider of `@leyyo/protect`: the data keys of the key ring
are wrapped and unwrapped by a symmetric Cloud KMS key instead of `PROTECT_MASTER_KEYS`, so the
master key stays in Cloud KMS and every use of it is in the audit logs.

## Install

```sh
npm i @leyyo/protect-gcp @leyyo/protect @leyyo/core
```

## Use

```ts
import { KeyManagementServiceClient } from '@google-cloud/kms';
import { masterKeys } from '@leyyo/protect';
import { GoogleMasterKeyProvider } from '@leyyo/protect-gcp';

masterKeys.use(
  new GoogleMasterKeyProvider({
    client: new KeyManagementServiceClient(), // the credentials of the application
    key: 'projects/shop/locations/europe-west1/keyRings/app/cryptoKeys/protect',
  }),
);
```

Once, at startup, before `lifecycle.start()`. The service account needs
`roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key.

- **The key is named without a version** (`leyyo.protect.gcp.invalid-key` otherwise): Cloud KMS
  wraps with the primary version and names it in its answer.
- **The binding is the additional authenticated data** of `encrypt` and `decrypt`: the id and the
  times of the key, and `|revoked` for a revoked one. A wrapping opens only with the binding it
  was made with (protect-t110).
- **The master id** of a stored key is `gcp-kms:<name of the key version that wrapped>`. After a
  rotation new keys are wrapped by the new primary version, older versions still unwrap while they
  are enabled, and `keyRing.rewrap()` moves every key to the primary version; then the old version
  can be disabled (protect-t110). Sealing a revocation wraps with the primary version too: Cloud
  KMS does not let choose another.
- **Another key**: the new name in `key`, the old one in `oldKeys`, deploy, `keyRing.rewrap()`,
  remove the old one. **From `PROTECT_MASTER_KEYS`**: set the provider, keep the variable, deploy,
  `keyRing.rewrap()`, remove the variable.
- `INVALID_ARGUMENT` of `decrypt` means "does not open"; every other status (`UNAVAILABLE`,
  `PERMISSION_DENIED`, `FAILED_PRECONDITION` of a disabled version, ...) is a
  `MasterKeyUnavailableError` (protect-t110).
- The CRC32C fields of the requests are not filled; the transport is TLS.

## Verified on

A fake of the client's `encrypt` and `decrypt` that encrypts for real (AES-256-GCM, versions, the
additional data) and fails with the gRPC codes of the service; **not** on Cloud KMS itself: there
is no emulator of it among the leyyo test containers and no account yet. The package is
`experimental` until it ran against a project.

## What the key ring does with it

The same as with every master key provider of `@leyyo/protect` (its README, "Master keys in a key
management service"): the unwrapped data keys live in memory only, the service is asked again
after half of `ProtectSettings.unwrapCacheMs` (a day) and a key it has not confirmed within the
whole time is not used (protect-t103, protect-t105). A call that fails is a
`MasterKeyUnavailableError` (503) that names the provider, the key and what the service said,
without key material (protect-t108); the ring then keeps to the keys it holds, takes no other
master key and makes no key (protect-t104).
