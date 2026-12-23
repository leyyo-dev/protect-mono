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

                    ░██
                    ░██
 ░███████  ░████████░██
░██       ░██    ░██░██
 ░███████ ░██    ░██░██
       ░██░██   ░███░██
 ░███████  ░█████░██░██
                 ░██
                 ░██
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 data-protection
🟩 key-store
🟩 sql
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/protect-sql

The key store of `@leyyo/protect` on a connection of `@leyyo/sql`: every key of the data
protection ring is a row of one table (its data key wrapped by a master key), in the application's
own database, next to its data. It runs on PostgreSQL, MySQL, SQLite, SQL Server and Oracle.

## Install

```sh
npm i @leyyo/protect-sql @leyyo/protect @leyyo/sql @leyyo/sql-postgres @leyyo/core
```

## Use

```ts
import { ProtectSql } from '@leyyo/protect-sql';

ProtectSql.create().configure({ sql: 'main' }).attach(); // table leyyo_protection_keys
// or, instead: the connection 'secure', the table 'keys'
// ProtectSql.create().configure({ sql: 'secure', table: 'keys' }).attach();
```

- `ProtectSql.create(name = 'main')` names the key store in `dataProtection`; the key ring reads
  `main`. `configure` is called once (`leyyo.protect.sql.configured`), before `attach`
  (`leyyo.protect.sql.not-configured`); a name attached twice is `leyyo.protect.name-taken`. The
  table is lowercase snake_case of at most 48 characters (`leyyo.protect.sql.invalid-table`), and
  the connection is found in `sqls` when the ring first loads (protect-t78).
- Two pods that make a key at once insert the same id; the primary key lets one in
  (`SqlDuplicateError` of `@leyyo/sql`), the other gets `false` and loads it (protect-t74).
- A database without statements here (`tech` other than `postgres`, `mysql`, `sqlite`, `mssql`,
  `oracle`) fails the first use with `leyyo.protect.sql.unsupported` (protect-t79).

## The table

| Column          | Type (PostgreSQL)     | What it holds                                         |
| --------------- | --------------------- | ----------------------------------------------------- |
| `id`            | `INTEGER` primary key | the id of the key (1, 2, ...)                         |
| `made_at`       | `VARCHAR(40)`         | when the key was made, ISO 8601                       |
| `activates_at`  | `VARCHAR(40)`         | from when it protects new payloads                    |
| `expires_at`    | `VARCHAR(40)`         | until when it protects new payloads                   |
| `revoked_at`    | `VARCHAR(40)` null    | when it was revoked                                   |
| `revoke_reason` | `VARCHAR(1000)` null  | why                                                   |
| `master_id`     | `VARCHAR(255)`        | the id of the master key that wraps it                |
| `wrapped`       | `VARCHAR(2000)`       | the wrapped data key (room for a KMS-wrapped one too) |

SQL Server takes `NVARCHAR` and `INT`, Oracle `VARCHAR2` and `NUMBER(10)`; Oracle keeps an empty
`revoke_reason` as `NULL`, read back as no reason.

The schema step `protect` (`leyyo run core.schema`) makes the table, or the start does when
`PROTECT_SQL_SCHEMA_ON_START` (or `SCHEMA_ON_START`) says so: on by default in `development` and
`test` (protect-t75). `SqlKeyStoreHost` joins the lifecycle when the package is imported and runs at
bootstrap after `SqlHost` of `@leyyo/sql` and before `ProtectionHost`, so the ring loads from a
table that exists:

- when the start does not make the schema (`staging`, `production`), it asks the database's
  catalog, and a missing table stops the start with `leyyo.protect.sql.missing-table`, which names
  `leyyo run core.schema`, instead of failing the ring's load with the error of the database
  (protect-t76);
- in a run of `leyyo run core.schema` (without `--step`, or with `--step protect`) it makes the
  table there, so the ring of that run loads on an empty schema; its `--dry-run` makes nothing and
  loads no ring (protect-t77).

A key store attached after that hook (inside a bootstrap hook that runs after it, or while the
application runs) gets the same step as it is attached, and its reads and writes wait for it. A
missing table of one attached inside the start stops the start with the same error; while the
application runs it is logged as an error and the `attach()` does not throw (protect-t141 to
protect-t143).

| Key                           | Default                   | What it does                             |
| ----------------------------- | ------------------------- | ---------------------------------------- |
| `PROTECT_SQL_SCHEMA_ON_START` | `SCHEMA_ON_START` decides | makes the table of the keys at the start |

## Tests

The store runs on SQLite in memory in the tests (protect-t73 to protect-t79). Against real servers
(ly-postgres, ly-mysql, ly-mssql, ly-oracle of the leyyo test containers) each server has its own
test, run when its host key is set with the other keys of its config: protect-t80 on PostgreSQL
(`SQL_POSTGRES_HOST`), protect-t127 on MySQL (`SQL_MYSQL_HOST`), protect-t128 on SQL Server
(`SQL_MSSQL_HOST`) and protect-t129 on Oracle (`SQL_ORACLE_HOST`). As one test (protect-t80) it
passed on all four on 2026-12-18.
