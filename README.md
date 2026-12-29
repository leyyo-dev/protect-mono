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

░█████████████  ░███████ ░████████  ░███████
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██ ░███████ ░██    ░██ ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

_Purpose-specific components for protecting application data and tokens._

🟩 leyyo
🟩 monorepo

🟦 typescript

🟥 x-monorepo

# @leyyo/protect-mono

Data protection of the Leyyo platform, like the ASP.NET Core Data Protection API: protectors by
purpose (AES-256-GCM with a key per message from HKDF-SHA256) over a key ring that rotates, kept in
a store shared by every pod and wrapped by master keys from the secrets. It protects cookies, CSRF
tokens, links with a token and sensitive fields of records. Built on 2026-11-18 for leyyo/common-mono's
todo [49]. Each workspace versions on its own.

The design is in [`docs/design.md`](docs/design.md), the later work in
`docs/todo.md` of leyyo/common-mono, the stories in [`docs/use-cases.md`](docs/use-cases.md).

| Workspace                                                                       | Package                                                                        | What it is                                                             |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| [base](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/base)     | [`@leyyo/protect`](https://www.npmjs.com/package/@leyyo/protect)               | protectors, the key ring and its rotation, the host (`x-be-component`) |
| [entity](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/entity) | [`@leyyo/protect-entity`](https://www.npmjs.com/package/@leyyo/protect-entity) | the key store on a record store of `@leyyo/entity` (`x-be-component`)  |
| [sql](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/sql)       | [`@leyyo/protect-sql`](https://www.npmjs.com/package/@leyyo/protect-sql)       | the key store on a connection of `@leyyo/sql` (`x-be-component`)       |
| [aws](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/aws)       | [`@leyyo/protect-aws`](https://www.npmjs.com/package/@leyyo/protect-aws)       | the master keys in AWS KMS (`x-be-component`)                          |
| [azure](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/azure)   | [`@leyyo/protect-azure`](https://www.npmjs.com/package/@leyyo/protect-azure)   | the master keys in Azure Key Vault (`x-be-component`)                  |
| [gcp](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/gcp)       | [`@leyyo/protect-gcp`](https://www.npmjs.com/package/@leyyo/protect-gcp)       | the master keys in Google Cloud KMS (`x-be-component`)                 |
| [vault](https://github.com/leyyo-dev/protect-mono/tree/main/workspaces/vault)   | [`@leyyo/protect-vault`](https://www.npmjs.com/package/@leyyo/protect-vault)   | the master keys in Vault Transit or OpenBao (`x-be-component`)         |

The master keys come from the secrets (`PROTECT_MASTER_KEYS`) or live in a key management service
(`masterKeys.use(new AwsMasterKeyProvider({ client, key }))`): the four drivers are verified on
fakes of their clients only, and `experimental` until each ran against its service.

```ts
ProtectEntity.create().configure({ store: 'main' }).attach(); // PROTECT_MASTER_KEYS from the secrets
const links = dataProtection.forPurpose('velo.account.reset-link');
const token = links.protect(userId, { ttlMs: 900_000 });
links.unprotect(token); // userId; ProtectedPayloadExpiredError after 15 minutes
```

Used by `@leyyo/caller-cookie` and `@leyyo/caller-csrf` (leyyo/caller-mono: encrypted cookies and
CSRF tokens) and by `@Encrypted` fields of `@leyyo/entity` (leyyo/entity-mono), each as an optional
peer.

## Commands

- `npm run check`: types, lint, format, unused code (knip) and tests; it must pass before a commit.
- `npm run fix`: formats and fixes what lint can.
- `leyyo commit "<message>"`, `leyyo publish`: the global leyyo CLI (`npm i -g @leyyo/cli-runner`).
- `leyyo generate <kind> <Name>` (`leyyo g`): new files of the leyyo kinds; `leyyo generate help`.
