### Security

- **Erasure entries.** An entry with the event `erasure_completed` or `erasure.completed` is stored without a causer, IP address, user agent, actor kind, principals, credential or request id. In 1.0.0-rc.10, a person who deleted their own account left their IP address and browser in the entry that closes the erasure when the product wrote it with `Activity::create()`; with `activity()->log()` this happened in earlier releases too. See [UPGRADING](UPGRADING.md#from-100-rc10-to-100-rc11).
