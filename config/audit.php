<?php

declare(strict_types=1);

/*
 * qiick/laravel-audit configuration.
 *
 * The package merges its defaults into Spatie's `activitylog` key, so
 * Spatie keeps reading its own configuration.
 */
return [
    /*
     * The secret floor: exact names (in any spelling) whose values are logged
     * as `[redacted]`, on top of the built-in list, every attribute cast as
     * `encrypted*` or `hashed`, and the built-in name parts (password, token,
     * secret, …). A model can add excludes; it cannot remove these.
     */
    'sensitive_attributes' => [
        'password',
        'remember_token',
        'two_factor_secret',
        'two_factor_recovery_codes',
        'key_hash',
        'previous_key_hash',
        'secret',
        'token_hash',
        'private_key',
    ],

    /*
     * Extra name parts that make an attribute or a nested key secret wherever
     * they appear, after normalising (lower case, no `_ - .` or spaces), for
     * names in other languages: ['chiave', 'motdepasse']. Moments, flags and
     * counts (`*_at`, datetime, boolean, integer casts) are not matched.
     */
    'sensitive_parts' => [],

    /*
     * Extra keys in `properties` and `attribute_changes` that the anonymiser
     * scrubs, on top of ip, user_agent, email, username, name, first_name and
     * last_name.
     */
    'personal_keys' => [],

    /* Fleet erasure uses one replacement for everyone so it adds no link between rows. */
    'erasure_tombstone' => 'erased',

    /* The user agent stored in `properties.user_agent` is cut to this length. */
    'user_agent_max_length' => 512,

    /*
     * Retention: general logs are kept 365 days and security logs 730 days,
     * because security events must remain available for two years. The list
     * below selects those logs; names compare in lower case. Retention days
     * are the minimum age limits. Spatie's activitylog:clean uses the same
     * policy and can request a longer age.
     */
    'retention_days' => 365,
    'security_log_names' => ['auth', 'security', 'access', 'api-keys'],
    'security_retention_days' => 730,

    'retention' => [
        // Keep this many newest activity rows per log, even past the age limit.
        'keep_latest' => 10000,

        // Default age limit for every log. Null uses each log's retention floor.
        'max_age_days' => null,

        // Total row cap. Floors, legal holds, proofs and keep_latest take precedence.
        'max_rows' => null,

        // Optional per-log overrides for keep_latest, max_age_days and max_rows.
        'logs' => [],

        // Properties removed from entries that keep_latest keeps past their
        // age limit and security_retention_days. An empty list keeps them.
        'context_keys' => ['ip', 'ip_address', 'user_agent', 'identifier', 'identifier_hash'],
    ],

    'chain' => [
        /*
         * The hourly `audit:seal` links new rows into their tamper-evident
         * hash chain (one per organisation). Turn it off only to schedule
         * `audit:seal` yourself; `audit:verify` checks the chains.
         */
        'schedule' => true,

        // HMAC with a dedicated key or one derived from Laravel's APP_KEY.
        'keyed' => true,
        'key' => env('AUDIT_CHAIN_KEY'),
        /*
         * Verification-only keys, comma-separated. `base64:<key>@<ISO 8601 date>`
         * retires a key: it then verifies only entries dated up to that moment.
         */
        'previous_keys' => array_map(
            static fn (string $key): string|array => str_starts_with($key, 'base64:') && str_contains($key, '@')
                ? array_combine(['key', 'valid_until'], explode('@', $key, 2))
                : $key,
            array_values(array_filter(
                array_map('trim', explode(',', (string) env('AUDIT_CHAIN_PREVIOUS_KEYS', ''))),
                static fn (string $key): bool => $key !== '',
            )),
        ),
    ],

    'prune' => [
        /*
         * Retention is a privacy obligation, so the provider schedules the
         * purge daily unless the product turns this off and schedules
         * `audit:prune` itself.
         */
        'schedule' => true,

        /* When the scheduled purge runs, every day, in UTC (HH:MM). */
        'time' => '03:00',

        /* Rows deleted per statement, so no delete locks the whole table. */
        'chunk_size' => 1000,

        /* Bound the total work across all logs and passes in one run. */
        'max_rows_per_run' => 20000,
        'max_seconds_per_run' => 30,

        /*
         * Database session limits for the purge's statements on the activity
         * table: each lock wait and each statement. Null keeps the session's
         * own limit. MySQL applies the statement limit to reads only.
         */
        'lock_timeout_seconds' => 5,
        'statement_timeout_seconds' => 10,
    ],

    'migrations' => [
        /* Load the package's activity_log migration (externa 1.x sets false). */
        'load' => env('AUDIT_MIGRATIONS_LOAD', true),
    ],

    /*
     * Morph id columns. Only externa 1.x changes them, to
     * `subject_ref` / `causer_ref`, until its v2.
     */
    'columns' => [
        'subject_id' => 'subject_id',
        'causer_id' => 'causer_id',
    ],
];
