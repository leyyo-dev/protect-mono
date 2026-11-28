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

                      ░██   ░██   ░██
                      ░██         ░██
 ░███████ ░████████░████████░██░████████░██    ░██
░██    ░██░██    ░██  ░██   ░██   ░██   ░██    ░██
░█████████░██    ░██  ░██   ░██   ░██   ░██    ░██
░██       ░██    ░██  ░██   ░██   ░██   ░██   ░███
 ░███████ ░██    ░██   ░████░██    ░████ ░█████░██
                                               ░██
                                         ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 key-store
🟩 entity
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/protect-entity

The key store of `@leyyo/protect` on an entity store of `@leyyo/entity`: every key of the data
protection ring is a record of the entity `leyyo.protect.ProtectionKey` (its data key wrapped by a
master key), in the application's own database, next to its data.

## Install

```sh
npm i @leyyo/protect-entity @leyyo/protect @leyyo/entity @leyyo/core
```

## Use

```ts
import { dataProtection } from '@leyyo/protect';
import { EntityKeyStore } from '@leyyo/protect-entity';

dataProtection.configure({ store: new EntityKeyStore() }); // store 'main', collection protection_keys
dataProtection.configure({ store: new EntityKeyStore({ store: 'secure', collection: 'keys' }) });
```

- `leyyo run entity.schema` plans its collection like any entity's.
- Two pods that make a key at once insert the same id; the unique id lets one in, the other loads
  it.
- `EntityKeyStoreHost` joins the lifecycle when the package is imported: at bootstrap it orders
  the entity stores (`EntityStoreHost`) before the key ring (`ProtectionHost`).
- The record keeps the key's creation time in `madeAt`; `createdAt` is the repository's own.
