### Changed

- **Known limits in the threat model.** The README threat model now lists the known limits: a deleted sealed entry is reported in the keyed chain whatever its log, while the unkeyed mode proves nothing against a database writer; outside production, one entry the database refuses blocks the activity buffer of that process; and `audit:verify` keeps one digest per erased entry in memory.
- **Measured verification memory.** The [verification runbook](docs/runbooks/audit-verification.md) replaces the memory estimate with measured numbers (8.7 MiB for 10,000 erased entries, 67.7 MiB for 100,000, 649 MiB for 1,000,000, on MySQL and SQLite) and the command to measure your own database.
