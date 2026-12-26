### Changed

- **Public API.** `ActivityAnonymiser::requestContextKeys()`, `ErasureSubjectData::identifierForms()` and `CleanActivityLogAction::executeWithResult()` are marked `@internal`: only the package calls them. `docs/public-api.md` lists every `@internal` method of a public class.
- **Threat model.** The README says that `audit:verify` does not report a deleted security entry that is older than `audit.retention_days`.
- **Verification runbook.** `audit:verify` keeps about 1 kB per erased entry in memory. The runbook says when to raise PHP's memory limit.
- **Buffered logging.** The README says that an entry the database refuses blocks the buffer of its process. Production refuses the buffer.

### Upgrade notes

- If your product deleted the API key of an erased person, [UPGRADING](UPGRADING.md#from-100-rc11-to-100-rc12) says where to find its UUID.
