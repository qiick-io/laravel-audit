### Fixed

- **Erasure memory.** An erasure read up to 1,000 whole audit entries at a time, so a history with many oversized entries could exceed PHP's memory limit. The scan (also of `ActivityAnonymiser::anonymiseBatch()`), the erasure proof and the legal-hold check of a replacement anonymiser now read at most 1,000 entries or 8 MiB at a time. A single larger entry is still read as a whole. Reports, scrubbed entries and proofs are unchanged.
