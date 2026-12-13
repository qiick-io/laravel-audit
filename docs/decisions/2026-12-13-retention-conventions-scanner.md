# 2026-12-13: Retention conventions scanner

The pinned app-ui F9 check expects a chunking call in the prune command.
Keep the command and Spatie clean on the same retention service so both entry
points apply the configured chunk size, retention floors and legal holds.
`RetentionPurgeService::deleteOlderThan()` selects up to that chunk size and
deletes only the selected IDs, then advances the cursor. The package
schedules `audit:prune` daily with `onOneServer()` and `withoutOverlapping()`.

`PruneActivityLogCommandTest` verifies chunking and both retention passes.
`PurgeConcurrencyTest` covers the scheduled lock settings and concurrent
deletes. Retain the F9 scanner exception until the pinned checker recognises
delegated chunking. Review the pin and remove the exception once the checker
passes, by 2027-01-31.
