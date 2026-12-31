### Changed

- **More known limits in the threat model.** The README now says that `audit:verify` cannot see a rollback of a chain together with its evidence table, that an entry is protected only once `audit:seal` has linked it, and that `LogsActivityTrait` also logs attributes in a model's `$hidden`. The [verification runbook](docs/runbooks/audit-verification.md#key-rotation) says that rotating a key does not revoke it.
