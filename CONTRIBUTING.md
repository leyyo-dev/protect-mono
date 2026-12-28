# Contributing

A Leyyo monorepo (the leyyo `mon` rules). Its packages live in `workspaces/<folder>` and share one
version; the root `workspaces` field lists them in build order. The developer tools (bump, commit,
publish, banner, generate) come from the global leyyo CLI (`npm i -g @leyyo/cli-runner`); nothing
a CI runs needs it.

## Dependencies

- `@leyyo/core` comes from the registry; it is a peer dependency of every package, and a dev
  dependency for its own tests.
- `@leyyo/entity` (leyyo/entity-mono) comes from the registry; it is a peer dependency of
  `@leyyo/protect-entity` and a dev dependency for its tests. `@leyyo/protect-entity` takes
  `@leyyo/protect` linked with `"*"` and needs the `leyyoOwned` repository option of `@leyyo/entity`
  2.0.8.
- `@leyyo/sql` (leyyo/sql-mono) comes from the registry; it is a peer dependency of
  `@leyyo/protect-sql`, and its drivers are dev dependencies for the tests on real servers.
- `@leyyo/protect` has no dependency besides `@leyyo/core` and Node's `node:crypto`; never add a
  crypto library.
- Inside this repository packages resolve to their source through the `@leyyo/protect-mono`
  condition (tsconfig `customConditions`, Vitest `resolve.conditions`), in builds to `dist/`.
  Every Leyyo monorepo has its own condition, so packages of another one resolve to their `dist/`.

## Code

English, JSDoc on every export, `.ts` extensions in relative imports, `import type`, full
strictness, no `any`, standard TC39 decorators, `@leyyo/core` imported first. FQNs come from each
package's `src/leyyo/namespace.ts` (`FQN.of('X')`, prefix `leyyo.protect`), made with `leyyo g fqn leyyo.protect -w base`.

## Tests

- Vitest; tests live in each package's `test/` folder as `*.test.ts`, named by their id
  (`[protect-t12] ...`, numbers from `commands/next-id.cjs` of leyyo/common-mono).
- `describe`/`test` are imported from `vitest` (never `it`); assertions use `node:assert`
  (`import { strict as assert } from 'node:assert'`). Never Vitest's `expect`.
- Test runs are quiet: test workers write nothing to stdout (`vitest.setup.ts`).
- `npm run test:dist` runs the tests on the built packages (after `npm run build`);
  `LEYYO_TEST_MODE` is `dist` then, `source` otherwise (`vitest.shared.ts`). What a package exports
  is imported by its name (`ProtectionKey` of `@leyyo/protect-entity`), never from `../src/...`. A
  test of an internal module (`EntityKeyStore`, `SqlKeyStore`) is a test of the sources only: it is
  skipped under `dist` (`test.skipIf(IS_DIST)` / `describe.skipIf(IS_DIST)`) and loads the module
  with `await import(...)` in a `beforeAll` or in the test, never with a static import, which would
  register the package's classes a second time beside the built copy (`FQN "…" is already used`)
  (2026-12-23).
- The key ring is tested on a memory key store (`dataProtection.attachMemory()`, or `MemoryKeyStore`
  of `@leyyo/protect/testing` attached as `main`) with a fake clock
  (`vi.useFakeTimers({ toFake: ['Date'] })`), the record store on the memory record store of
  `@leyyo/entity/testing`; no container is needed.
- Tests on real servers run only when their keys are set (`testTool.envOf`) and are skipped
  otherwise; the keys are in the README of leyyo/docker-compose's `test-containers`:
  `@leyyo/protect-sql` on `ly-postgres`, `ly-mysql`, `ly-mssql` and `ly-oracle` (`SQL_*`),
  `@leyyo/protect-vault` on `ly-vault` (`PROTECT_VAULT_URL`, `PROTECT_VAULT_TOKEN`).
- A suite gated on a server's keys names what it runs against with `vitestKit.useRealRun(...)` of
  `@leyyo/test` (the Vault suite does; the SQL key store runs all its servers in one test and
  records nothing yet). A full run with the server keys and `LEYYO_REAL_RUNS=1`
  (`LEYYO_REAL_RUNS=1 npm test`) records it in `docs/real-runs.json`; never record with a filter
  (`-t`, one file), and never write a line by hand.
- `@leyyo/http-fetch` is a dev dependency of `@leyyo/protect-vault`, for its tests on a real
  server only.

## Before committing

`npm run check` must pass. Packages version on their own: every commit raises the version of
each package it changes and leaves the others as they are. Stage the files (`git add`), then
`leyyo commit "<message>"` raises the build number of the changed packages when needed
(`leyyo bump minor -w <workspace>` and the like for a bigger step). The pre-commit hook
(`leyyo guard`) refuses a commit that leaves a changed package at its version in `HEAD` or moves
the version of a package that did not change.
