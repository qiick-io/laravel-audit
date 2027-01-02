### Fixed

- **Bounded collection reads.** Erasure hold checks, chain seal and verify, and the retention sweep now read growing sets in ordered pages, so a large hold, tenant set or log-name list is no longer loaded in one query.
