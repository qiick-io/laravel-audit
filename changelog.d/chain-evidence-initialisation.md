### Added

- **Retired chain keys.** An entry of `audit.chain.previous_keys` can carry a `valid_until` date (`['key' => ..., 'valid_until' => '2026-12-31T12:00:00Z']`, or `base64:<key>@<date>` in `AUDIT_CHAIN_PREVIOUS_KEYS`). The retired key then verifies only entries whose signed date is not after it. Boot refuses a malformed entry or a date that does not exist, and a key listed twice keeps its earliest date.
- **Evidence initialisations.** `audit:verify --json` lists the signed initialisation records of the evidence migration under a new `initialisations` key. While one awaits review, `audit:verify` exits 2. `Audit::acknowledgeChainInitialisation($organisationId, $sequence, $reason, $reviewer)` records the review and writes a `chain-initialisation-acknowledged` audit entry.
- **Chain starts.** The first seal of a chain leaves a signed start record, listed under `starts` in `audit:verify --json`. When the oldest entry of that first seal is more than 65 minutes old, or a later seal signs an entry dated more than 65 minutes before the first seal, an initialisation record awaits review instead.

### Changed

- **Breaking: required reviewer.** `Audit::acknowledgeHistoricalBreak()` now requires a reason and the stored reviewer model, and writes a `historical-break-acknowledged` audit entry in the same transaction, like the gap acknowledgement.
- **Security logs.** `audit.security_log_names` extends the built-in `auth` log instead of replacing it, like `audit.sensitive_attributes`. An empty list is valid.

### Security

- **Evidence migration.** When the evidence migration signs existing sealed rows, it writes a signed initialisation record for each chain that the checkpoint covers, and seals a `chain-evidence-initialised` audit entry onto the chain, in the same transaction, so every initialisation stays visible and awaits review. The retention job leaves a chain alone while an initialisation of it awaits review. See [UPGRADING.md](UPGRADING.md#from-100-rc16-to-100-rc17).

### Upgrade notes

- Add the event labels `activity.events.chain-evidence-initialised`, `activity.events.chain-initialisation-acknowledged` and `activity.events.historical-break-acknowledged` in every locale. After an upgrade from 1.0.0-rc.13 or earlier, review and acknowledge each listed initialisation; `audit:verify` exits 2 until then.
