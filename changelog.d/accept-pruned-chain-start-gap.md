### Fixed

- **Pre-upgrade purge gaps.** After the evidence migration, `audit:verify` again accepts a gap left by a purge before 1.0.0-rc.14, at the start of a chain or inside it, when its signed predecessor date is older than the general retention floor, as rc.13 did. Other historical gaps are reported as `historical gap at seal positions <first>-<last> is not acknowledged` instead of a missing chain start.
- **Retention purge.** The purge now skips a chain with an unacknowledged historical gap that no purge can explain, as it already did for historical breaks, and reports it in `failedChains`.
