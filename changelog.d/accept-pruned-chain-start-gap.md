### Added

- **Reviewed gap acknowledgement.** `Audit::acknowledgeHistoricalGaps($organisationId, $firstPositions, $reason, $reviewer)` acknowledges the listed historical gaps of one chain in one reviewed step. It and `Audit::acknowledgeHistoricalGap()`, which now also accepts a reason and a reviewer, write an audit entry with the gaps, the reason and the reviewer.

### Changed

- **Gaps awaiting review.** `audit:verify` reports a historical gap that the evidence migration inventoried under the new `reviews` key, with its seal positions and a `predates_retention_floors` hint, instead of a missing chain start or a broken link. Verification continues past it, so later problems in the chain are still found, and the exit code stays 1 until the gap is acknowledged.

### Fixed

- **Retention purge.** The purge skips a chain with an unacknowledged historical gap, as it already did for historical breaks, and reports it in `failedChains`. The expired-context pass now skips these chains too.
