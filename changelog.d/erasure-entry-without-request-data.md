### Security

- **Erasure entries.** An entry with the event `erasure_completed` or `erasure.completed` is stored without a causer, IP address, user agent, actor kind, principals, credential or request id. In 1.0.0-rc.10, a person who deleted their own account left their IP address and browser in the entry that closes the erasure when the product wrote it with `Activity::create()`; with `activity()->log()` this happened in earlier releases too. See [UPGRADING](UPGRADING.md#from-100-rc10-to-100-rc11).

### Fixed

- **Proofs on a NOT NULL organisation.** On a table whose `organisation_id` is NOT NULL, `audit:prune`, a full erasure and `Audit::recordErasure()` write their proof in the chain of the entries' own organisation. Since 1.0.0-rc.8, `audit:prune` failed there once it had expired context to clear.
- **`audit:check` advice.** For a `description` narrower than `MEDIUMTEXT`, the command names the package migration to run, also for products that load their own table. It suggested recreating the database.
