### Fixed

- **Erasure of long values.** The address pattern of the anonymiser started again after every dot, so erasing an entry with a long value of dotted words (100 kB and more) took seconds to minutes inside the erasure transaction. It now reads each value once. The addresses it matches are the same.
