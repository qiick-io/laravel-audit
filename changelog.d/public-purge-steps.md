### Added

- `Audit::withStatementLimits()` runs a product's own purge step, or the entry with its result, with the lock and statement timeouts of `audit.prune`.
- `Audit::clearExpiredContext()` removes chosen properties from a batch of old entries and records the change in the audit chain. It never changes entries under a legal hold, erasure proofs or entries younger than `audit.security_retention_days`.

### Upgrade notes

- No migration. Products that use `RetentionStatementLimitService` or `ClearExpiredContextAction` should switch to these methods, because internal classes can change in any release. See [UPGRADING](UPGRADING.md#from-100-rc8-to-100-rc9).
