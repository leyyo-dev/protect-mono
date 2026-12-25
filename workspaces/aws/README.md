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

 ░██████ ░██    ░██    ░██ ░███████
      ░██░██    ░██    ░██░██
 ░███████ ░██  ░████  ░██  ░███████
░██   ░██  ░██░██ ░██░██         ░██
 ░█████░██  ░███   ░███    ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 master-key
🟩 aws
🟩 kms
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental — may change in any release.

# @leyyo/protect-aws

AWS KMS as the master key provider of `@leyyo/protect`: the data keys of the key ring are wrapped
and unwrapped by a symmetric KMS key instead of `PROTECT_MASTER_KEYS`, so the master key stays
in KMS and every use of it is in CloudTrail.

## Install

```sh
npm i @leyyo/protect-aws @leyyo/protect @leyyo/core
```

## Use

```ts
import { KMSClient } from '@aws-sdk/client-kms';
import { masterKeys } from '@leyyo/protect';
import { AwsMasterKeyProvider } from '@leyyo/protect-aws';

masterKeys.use(
  new AwsMasterKeyProvider({
    client: new KMSClient(), // the region and the credentials of the application
    key: 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab',
  }),
);
```

Once, at startup, before `lifecycle.start()`. The role of the application needs `kms:Encrypt` and
`kms:Decrypt` on the key.

- **A KMS that does not answer.** `KMSClient` sets no time limit of its own. The key ring gives up on
  a call after 30 seconds (`MasterKeyUnavailableError`, `reason: 'timeout'`; the same for every
  provider, protect-t148) and asks again at its next refresh; give the client a shorter limit with
  `requestHandler: { connectionTimeout: 3000, requestTimeout: 5000 }`.
- **The key is named by its ARN.** An alias or a bare key id is refused
  (`leyyo.protect.aws.invalid-key`): an alias can be pointed at another key, and every `Decrypt`
  names its key, so a wrapping is never opened by another key than the stored key says
  (protect-t109).
- **The binding is the encryption context** (`leyyo.protect.binding`): the id and the times of the
  key, and `|revoked` for a revoked one. KMS authenticates it, so a wrapping opens only with the
  context it was made with: a writer of the key store can neither move it to another record nor
  open a revoked key as a live one (protect-t109). The context is written to CloudTrail in clear;
  it holds no secret.
- **The master id** of a stored key is `aws-kms:<key ARN>`. KMS rotates a key behind its ARN and
  keeps every older version for `Decrypt`, so a rotation in KMS needs nothing here, also no
  `keyRing.rewrap()`.
- **Another KMS key**: put the new ARN in `key` and the old one in `oldKeys`, deploy, call
  `keyRing.rewrap()` once, then remove the old one.
- **From `PROTECT_MASTER_KEYS`**: set the provider, keep the variable, deploy, call
  `keyRing.rewrap()` once, then remove the variable.
- `InvalidCiphertextException` and `IncorrectKeyException` of `Decrypt` mean "does not open";
  every other failure (throttling, access denied, a disabled key, the network) is a
  `MasterKeyUnavailableError` (protect-t109).

## Verified on

A fake of the client's `send` that encrypts for real (AES-256-GCM, the context as additional data)
and fails with the error names of KMS; **not** on KMS itself and not on LocalStack: `ly-localstack`
of leyyo/docker-compose lists `kms` in its `SERVICES` since 2026-12-23, but the image does not
start without an account token (`LOCALSTACK_AUTH_TOKEN`), so no test ran against it. The package
is `experimental` until it ran against an account or a LocalStack.

## What the key ring does with it

The same as with every master key provider of `@leyyo/protect` (its README, "Master keys in a key
management service"): the unwrapped data keys live in memory only, the service is asked again
after half of `ProtectSettings.unwrapCacheMs` (a day) and a key it has not confirmed within the
whole time is not used (protect-t103, protect-t105). A call that fails is a
`MasterKeyUnavailableError` (503) that names the provider, the key and what the service said,
without key material (protect-t108); the ring then keeps to the keys it holds, takes no other
master key and makes no key (protect-t104).
