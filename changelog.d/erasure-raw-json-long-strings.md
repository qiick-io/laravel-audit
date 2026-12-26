### Fixed

- **Erasure of stored JSON that PHP cannot decode.** When such a column held a string of about 10 kB or more, the pattern that reads one string failed and the column kept every string as it was, while the entry was recorded as erased. Strings of any length are now read. If a pattern still cannot read a column, the erasure stops with a `RuntimeException` and is rolled back.
