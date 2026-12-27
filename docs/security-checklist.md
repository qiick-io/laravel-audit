# Security checklist

The risks of the design (`projects/qiick/packages/laravel-audit-design.md`
§7) and the tests that hold each one. Every item landed red first.

| # | Attack or failure | Covering test |
| --- | --- | --- |
| A1 | a secret leaks into `attribute_changes` or `properties` | `tests/Feature/LogsActivitySecretFloorTest.php` (create, update, delete, explicit / JSON / relation paths, emptied config), `tests/Unit/SecretAttributeFloorTest.php`, `tests/Feature/LogActivityActionTest.php` (nested keys, value patterns and placeholders on direct and buffered writes), `tests/Feature/Rc9AggressiveFindingsTest.php` (`Activity::create()` still applies the floor) |
| A2 | a caller forges `api_key_id`, `ip` or `actor_kind` in properties | `tests/Feature/AttributionTest.php` (`overwrites reserved keys a caller forged`, `removes forged credential keys`, `wins over a product beforeLogging callback`, buffered rows), `tests/Feature/Rc9AggressiveFindingsTest.php` (`Activity::create()` still applies attribution) |
| A3 | a caller stamps another tenant through `properties.organisation_id` | `tests/Feature/AttributionTest.php` (`never takes the organisation from properties`, `stamps an explicit organisation`, non-UUID refused) |
| A4 | a multi-organisation user's row gets the wrong organisation | `tests/Feature/AttributionTest.php` (`asks the bound OrganisationResolverContract`): the package uses the product resolver's answer; choosing the active team is the product resolver's job |
| A5 | rows of organisation A are visible in organisation B | `tests/Feature/ActivityScopesTest.php` (`scopes rows to one organisation and never shows null-organisation rows`) |
| A6 | a bigint `api_key_id` or `api_key_created_by` leaves the database | `tests/Unit/AuditActorTest.php`, `tests/Feature/AuditContextTest.php`; `tests/Feature/IntegrationTest.php` (the row's bigint `id` is never serialised) |
| A7 | the anonymiser misses rows | `tests/Feature/ActivityAnonymiserTest.php` (morph map, causer and subject, every ref, nested keys, second run = 0, `anonymised_at`, configured columns, more than one chunk) |
| A8 | an erasure deletes evidence | `tests/Feature/ActivityAnonymiserTest.php` (`never deletes a row or changes its event, log, timestamps or morphs`), `tests/Feature/IntegrationTest.php` |
| A9 | the log is turned off or loses events | `tests/Unit/AuditBootChecksTest.php`, `tests/Feature/ProductionBootFailsTest.php`, `tests/Feature/Rc9AggressiveFindingsTest.php` (malformed UTF-8, `INF` and `NAN` still record the event; empty secret names and an unsafe tombstone fail boot) |
| A10 | log injection: CR/LF or HTML in `description` | `tests/Feature/IntegrationTest.php` (stored as is); escaping when rendered stays with the product's page |
| A11 | PostgreSQL type error on `causer_id` | `tests/Feature/ActivityScopesTest.php` (scopes, bindings, subject relation, eager loading), `tests/Feature/CausesActivityTest.php` (causer relation), on PostgreSQL in CI |
| A12 | the externa backfill corrupts or skips rows | not in this package: `audit:backfill --verify` and the dual write stay with externa 1.6.0 |
| A13 | timestamps in the wrong zone | `tests/Feature/LogActivityActionTest.php` (stored and serialised UTC in a non-UTC app), `tests/Feature/ActivityChainTest.php` (caller dates have no effect) |
| A14 | Free-text scrubbing preserves evidence and removes the person's permitted search keys from linked rows | `tests/Feature/CauserOnlyErasureTest.php` (`scrubs verified contacts and public IDs only on linked rows`), `tests/Feature/ActivityAnonymiserTest.php` (description, JSON strings and IP token boundaries), `tests/Feature/Rc9AggressiveFindingsTest.php` (internationalised email domain) |

Retention: `tests/Feature/PruneActivityLogCommandTest.php`,
`tests/Feature/PurgeScheduleConfigTest.php`,
`tests/Feature/CleanActivityLogActionTest.php` (Spatie's `activitylog:clean`
honours both floors). Expiry of the identifying context of kept rows:
`tests/Feature/RetentionContextExpiryTest.php`. Statement limits of the purge:
`tests/Unit/RetentionStatementLimitServiceTest.php` and, on the server engines,
`tests/Feature/RetentionStatementLimitTest.php`. Legal hold (`retain_until`) in prune and erasure,
including a hold set mid-run: `tests/Feature/LegalHoldTest.php`. Forged
principal columns and hold at write time: `tests/Feature/AttributionTest.php`,
`tests/Feature/LogActivityActionTest.php`. Hash format tags fail closed:
`tests/Unit/ActivityHashFormatEnumTest.php`. Hash chain (seal, end-to-end
verify, tampering of each column, deletion, removed hashes, prune gaps,
erasure after seal, per-organisation chains, product anonymisers that skip
holds or salts): `tests/Feature/ActivityChainTest.php` also proves that
retained evidence remains verifiable after erasure and that one failed chain
head cannot stall healthy chains. Request context ownership is tested in
`tests/Feature/ExporterConformanceTest.php`. A shared agent never
hands one owner's rows to another: `tests/Feature/ExporterConformanceTest.php`
(X21), `tests/Feature/AuditEraserTest.php`. Deploy check on adopted tables
(columns, widths, indexes, hash tags, MySQL `description` width): `tests/Feature/AuditCheckCommandTest.php`. Write-once rows: `tests/Feature/ActivityImmutabilityTest.php`,
`tests/Arch/ActivityWritesArchitectureTest.php`.
