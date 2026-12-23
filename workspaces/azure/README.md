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

 ░██████  ░█████████░██    ░██░██░████░███████
      ░██      ░███ ░██    ░██░███   ░██    ░██
 ░███████    ░███   ░██    ░██░██    ░█████████
░██   ░██  ░███     ░██   ░███░██    ░██
 ░█████░██░█████████ ░█████░██░██     ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 master-key
🟩 azure
🟩 key-vault
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental — may change in any release.

# @leyyo/protect-azure

Azure Key Vault as the master key provider of `@leyyo/protect`: the data keys of the key ring are
wrapped by an RSA key of the vault instead of `PROTECT_MASTER_KEYS`, so the private key stays
in the vault and every use of it is in its logs.

## Install

```sh
npm i @leyyo/protect-azure @leyyo/protect @leyyo/core @azure/identity
```

## Use

```ts
import { DefaultAzureCredential } from '@azure/identity';
import { CryptographyClient } from '@azure/keyvault-keys';
import { masterKeys } from '@leyyo/protect';
import { AzureMasterKeyProvider } from '@leyyo/protect-azure';

const credential = new DefaultAzureCredential();
masterKeys.use(
  new AzureMasterKeyProvider({
    cryptography: (keyId) => new CryptographyClient(keyId, credential),
    key: 'https://shop.vault.azure.net/keys/protect', // an RSA key, without a version
  }),
);
```

Once, at startup, before `lifecycle.start()`. The identity needs the key permissions `wrapKey`,
`unwrapKey`, `sign` and `verify` (the role Key Vault Crypto User), and the key allows these four
operations.

## How the binding is kept

`wrapKey` of an RSA key has no additional data, and anyone who has the public key can wrap. A
wrapping made with it alone would let a writer of the key store put in a key of their own, or
give a wrapping another binding. So a wrapping is three parts:

```
wrapped = W . C . S                       (base64url, joined with ".")
W = wrapKey(RSA-OAEP-256, k)              k: 256 random bits, made for this wrapping
C = AES-256-GCM(k, data key, additional data = binding)
S = sign(PS256, SHA-256(domain | key version id | binding | W | C))
```

The signature needs the private key. An unwrap checks it first (`verify`) and unwraps only what
holds: a wrapping made with the public key alone, another binding, or a signature of another
wrapping is refused before anything is unwrapped (protect-t111). It costs two calls per wrap and
two per unwrap; the key ring keeps what it unwrapped in memory (`unwrapCacheMs`).

- **The key is named without a version** (`leyyo.protect.azure.invalid-key` otherwise): the newest
  version wraps.
- **The master id** of a stored key is `azure-key-vault:<id of the key version>`. After a rotation
  new keys are wrapped by the new version, older versions still unwrap while they are enabled,
  `keyRing.rewrap()` moves every key to the newest one, and a revocation is sealed with the
  version the key has (protect-t111).
- **Another key**: the new id in `key`, the old one in `oldKeys`, deploy, `keyRing.rewrap()`,
  remove the old one. **From `PROTECT_MASTER_KEYS`**: set the provider, keep the variable, deploy,
  `keyRing.rewrap()`, remove the variable.
- A wrapping with an RSA key of 4096 bits is about 1450 characters, within the 2000 a key store
  holds.
- A failed call (throttling, 403, the network) is a `MasterKeyUnavailableError` (protect-t111).
- Not built: the AES keys of Managed HSM (`A256GCM` with additional data), which would need no
  signature; nothing here could check them.

## Verified on

A fake of `CryptographyClient` with real RSA-OAEP-256 and RSA-PSS on key pairs made in the test;
**not** on Key Vault itself: there is no emulator of its keys among the leyyo test containers and
no account yet. The fake signs a hash of the digest it is given (Node signs no ready digest),
which Key Vault does not; the provider only needs `sign` and `verify` to agree. The package is
`experimental` until it ran against a vault.

## What the key ring does with it

The same as with every master key provider of `@leyyo/protect` (its README, "Master keys in a key
management service"): the unwrapped data keys live in memory only, the service is asked again
after half of `ProtectSettings.unwrapCacheMs` (a day) and a key it has not confirmed within the
whole time is not used (protect-t103, protect-t105). A call that fails is a
`MasterKeyUnavailableError` (503) that names the provider, the key and what the service said,
without key material (protect-t108); the ring then keeps to the keys it holds, takes no other
master key and makes no key (protect-t104).
