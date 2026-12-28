# Changelog

## 2.0.4 (2026-12-28)

leyyo build and leyyo extract in place of the build chain and leyyo gen (cli-1087)

## 2.0.3 (2026-12-28)

the leyyo files stand in src/leyyo/ and names are FQN.of (fil.2); the system files are the ones every repository shares (tol.3.1); every lint rule of leyyo is on

## 2.0.2 (2026-12-23)

tests: suites against real servers record their run with vitestKit.useRealRun (site-33)

## 2.0.1 (2026-12-23)

protect-vault: a deleted or unusable key is unavailable, not a tampered value; real-server tests on Vault (protect-115)

## 2.0.0 (2026-12-23)

protect: master keys in a key management service (AWS KMS, Cloud KMS, Key Vault, Vault Transit) through masterKeys.use, the binding of a key kept by each (protect-1)
