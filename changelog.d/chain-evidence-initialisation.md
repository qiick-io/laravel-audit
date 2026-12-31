### Added

- **Retired chain keys.** An entry of `audit.chain.previous_keys` can carry a `valid_until` date (`['key' => ..., 'valid_until' => '2026-12-31T12:00:00Z']`, or `base64:<key>@<date>` in `AUDIT_CHAIN_PREVIOUS_KEYS`). The retired key then verifies only entries whose signed date is not after it. Boot refuses a malformed entry.
- **Evidence initialisations.** `audit:verify --json` lists the entries the evidence migration sealed under a new `initialisations` key, and the console report shows each one as a warning.

### Changed

- **Breaking: required reviewer.** `Audit::acknowledgeHistoricalBreak()` now requires a reason and the stored reviewer model, and writes a `historical-break-acknowledged` audit entry in the same transaction, like the gap acknowledgement.
- **Security logs.** `audit.security_log_names` extends the built-in `auth` log instead of replacing it, like `audit.sensitive_attributes`. An empty list is valid.

### Security

- **Evidence migration.** When the evidence migration signs existing sealed rows, it seals one `chain-evidence-initialised` audit entry onto each chain in the same transaction, before the chain's checkpoint, so every initialisation stays visible in the signed chain. See [UPGRADING.md](UPGRADING.md#from-100-rc16-to-100-rc17).

### Upgrade notes

- Add the event labels `activity.events.chain-evidence-initialised` and `activity.events.historical-break-acknowledged` in every locale, and alert on new `initialisations` entries in `audit:verify --json`.
