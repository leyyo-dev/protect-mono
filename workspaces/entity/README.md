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

The key store of `@leyyo/protect` on a record store of `@leyyo/entity`: every key of the data
protection ring is a record of the entity `leyyo.protect.ProtectionKey` (its data key wrapped by a
master key), in the application's own database, next to its data.

## Install

```sh
npm i @leyyo/protect-entity @leyyo/protect @leyyo/entity @leyyo/core
```

## Use

```ts
import { ProtectEntity } from '@leyyo/protect-entity';

ProtectEntity.create().configure({ store: 'main' }).attach(); // collection leyyo_entity_protection_keys
// or, instead: the record store 'secure', the collection 'keys'
// ProtectEntity.create().configure({ store: 'secure', collection: 'keys' }).attach();
```

- `ProtectEntity.create(name = 'main')` names the key store in `dataProtection`; the key ring
  reads `main`. `configure` is called once (`leyyo.protect.entity.configured`), before `attach`
  (`leyyo.protect.entity.not-configured`); a name attached twice is `leyyo.protect.name-taken`.

- `attach` makes the repository of the keys, so `leyyo run entity.schema` (and `core.schema`)
  plans its collection like any entity's (protect-t64) and makes it at bootstrap, before the ring
  loads: on an empty schema the deploy step makes the table it needs (protect-t65). Its
  `--dry-run` makes nothing and loads no ring (`ProtectionHost` skips it in a dry run of a schema
  task, protect-t66), so the plan of a first deploy can be read before the deploy.
- Two pods that make a key at once insert the same id; the unique id lets one in, the other loads
  it.
- The ring is read page by page in the order of the ids, each page after the last id of the page
  before, so a key record removed in the database while it loads moves no other key out of the
  read (protect-t133).
- `EntityKeyStoreHost` joins the lifecycle when the package is imported: at bootstrap it orders
  the record stores (`RecordStoreHost`) and the entity schema (`EntitySchemaHost`) before the key
  ring (`ProtectionHost`).
- A key store attached after that hook (inside a bootstrap hook that runs after it, or while the
  application runs) gets its collection as it is attached, where the start or the task makes the
  schema, and its reads and writes wait for it. Inside the start a failure stops the start; while
  the application runs it is logged as an error and `attach()` does not throw (protect-t144,
  protect-t145).
- The record keeps the key's creation time in `madeAt`; `createdAt` is the repository's own.
