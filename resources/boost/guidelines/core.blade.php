## Qiick Laravel Audit

Activity logging with credential attribution, secret redaction, retention and tamper-evident sealing. Install with `composer require qiick/laravel-audit:1.0.0-rc.1`, publish `audit-config`, migrate, then run `php artisan audit:check`. Follow the upgrade guide if the application already owns an `activity_log` table.

- Use `Qiick\Audit\Concerns\LogsActivityTrait` so automatic model logging keeps the secret floor. Keep arbitrary secrets out of descriptions and log inputs.
- Resolve actors and organisations from server-side context. Use the `organisation_id` column for the organisation and leave reserved actor fields to the package.
- Keep an activity row on the same connection and in the same transaction as the successful change it describes. Log refused attempts outside a transaction that rolls back.
- Treat `activity_log` as append-only. Use package maintenance paths for sealing, pruning and erasure.
