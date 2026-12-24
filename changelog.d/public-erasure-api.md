### Added

- `ActivityAnonymiser::anonymiseBatch()` erases a bounded number of a person's entries and commits them with their proof, for products that erase a long history in steps. The product keeps the cursor and drives the batches.
- `ActivityAnonymiser::concernsPerson()` says whether an entry belongs to a person, with the rule that erasure and export use.
- `Audit::recordErasure()` proves in the audit chain that the product itself removed personal data from entries. `Audit::erasureTombstone()` returns the configured tombstone.

### Upgrade notes

- No migration. Products that erase through `ActivityChainService`, `AuditConfigService`, `AuditCommitService` or non-public methods of `ActivityAnonymiser` should switch to the public methods before 1.0.0. See [UPGRADING](UPGRADING.md#from-100-rc9-to-100-rc10).
