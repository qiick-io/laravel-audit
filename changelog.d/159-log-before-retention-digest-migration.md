### Fixed

- **Fresh installs.** Logging no longer fails when a product migration dated before `2026_12_27_000000_create_audit_chain_evidence_table.php` writes activity. New entries leave the reserved and chain columns out of the INSERT, and the database stores them as null (#159).
