### Fixed

- **Long scans on MySQL and MariaDB.** Since the size-bounded pages, an erasure or export read every remaining matching entry again for each 1,000 entries, so the time grew with the square of the history: 400,000 entries took 38 seconds for the keys alone. The keys of 50 pages are now read at a time, which takes 1 second.
