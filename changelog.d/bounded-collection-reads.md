### Fixed

- **Bounded collection reads.** Erasure reads each hold and salt-release set once as a locked ordered id list, then pages the digest and salt work over that list. Chain seal and verify, and the retention sweep, now read growing sets in ordered pages, so a large tenant set or log-name list is no longer loaded in one query.
