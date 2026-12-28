<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Events\RetentionCapExceededEvent;
use Qiick\Audit\Tests\Support\PurgeClock;
use Random\Engine\Mt19937;
use Random\Randomizer;

/*
 * Data minimisation: the newest-entries rule can keep an entry for years. Past
 * the larger of its maximum age and the security floor, it loses what
 * identifies the visitor, and the audit chain records the change.
 */

uses(DatabaseMigrations::class);

const EXPIRING_CONTEXT = ['ip' => '192.0.2.7', 'ip_address' => '192.0.2.7', 'user_agent' => 'Browser', 'identifier' => 'ada@example.com', 'identifier_hash' => 'abc'];

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 12, 23)->setTime(12, 0));
});

/** @param array<string, mixed>|string|null $properties */
function contextRow(?string $logName, int $age, array|string|null $properties = [...EXPIRING_CONTEXT, 'actor_kind' => 'user'], array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => $logName,
        'description' => 'Context fixture',
        'properties' => is_array($properties) ? json_encode($properties) : $properties,
        'created_at' => now('UTC')->subDays($age),
        ...$attributes,
    ]);
}

/** @return array<string, mixed>|null */
function storedContext(int $id): ?array
{
    return json_decode((string) DB::table('activity_log')->where('id', $id)->value('properties'), true);
}

/** @return list<int> the ids that still have an IP address */
function idsWithContext(): array
{
    return DB::table('activity_log')->where('is_erasure_record', false)->orderBy('id')->pluck('id')
        ->map(fn (mixed $id): int => (int) $id)->filter(fn (int $id): bool => isset(storedContext($id)['ip']))->values()->all();
}

it('leaves the context of a chain the purge reports as skipped', function (): void {
    $organisation = '0193a3b0-7c1d-7000-8000-000000000001';
    $skipped = contextRow('auth', 731, attributes: ['organisation_id' => $organisation, 'chain_key' => $organisation]);
    $cleared = contextRow('auth', 731);
    $this->artisan('audit:seal')->assertSuccessful();
    // An unacknowledged historical gap holds the chain back from every retention write.
    DB::table('audit_chain_evidence')->insert([
        'activity_table' => 'activity_log', 'chain_partition' => $organisation, 'first_position' => 5, 'last_position' => 5,
        'content_hash' => 'sha256:v1:'.str_repeat('a', 64), 'created_at' => now('UTC'), 'kind' => 'historical-gap', 'digest' => 'unchecked',
    ]);

    $result = Audit::prune();

    expect($result->failedChains)->toBe([$organisation])
        ->and(storedContext($skipped))->toEqual([...EXPIRING_CONTEXT, 'actor_kind' => 'user'])
        ->and(storedContext($cleared))->toBe(['actor_kind' => 'user']);
});

it('leaves a chain awaiting review unchanged when the product clears expired context', function (): void {
    $organisation = '0193a3b0-7c1d-7000-8000-000000000001';
    $skipped = contextRow('auth', 731, attributes: ['organisation_id' => $organisation, 'chain_key' => $organisation]);
    $this->artisan('audit:seal')->assertSuccessful();
    DB::table('audit_chain_evidence')->insert([
        'activity_table' => 'activity_log', 'chain_partition' => $organisation, 'first_position' => 5, 'last_position' => 5,
        'content_hash' => 'sha256:v1:'.str_repeat('a', 64), 'created_at' => now('UTC'), 'kind' => 'historical-gap', 'digest' => 'unchecked',
    ]);

    $changed = Audit::clearExpiredContext(DB::table('activity_log')->where('id', $skipped), [$skipped], ['ip', 'ip_address', 'user_agent', 'identifier', 'identifier_hash']);

    expect($changed)->toBe(0)
        ->and(storedContext($skipped))->toEqual([...EXPIRING_CONTEXT, 'actor_kind' => 'user']);
});

it('clears the context of kept entries of every log and keeps the chain verifiable', function (): void {
    $expired = [contextRow('auth', 731), contextRow('projects', 731), contextRow(null, 731)];
    $exact = contextRow('auth', 730);
    $this->artisan('audit:seal')->assertSuccessful();

    $this->artisan('audit:prune', ['--dry-run' => true])
        ->expectsOutput('Would clear the identifying context of 3 expired rows that keep_latest keeps.')
        ->assertSuccessful();
    expect(idsWithContext())->toBe([...$expired, $exact]);

    $this->artisan('audit:prune')
        ->expectsOutput('Purged 0 general rows and 0 security rows.')
        ->expectsOutput('Cleared the identifying context of 3 expired rows that keep_latest keeps.')
        ->assertSuccessful();

    foreach ($expired as $id) {
        expect(storedContext($id))->toBe(['actor_kind' => 'user']);
        $row = DB::table('activity_log')->find($id);
        expect($row->personal_salt)->toBeNull()->and($row->anonymised_at)->not->toBeNull();
    }

    expect(idsWithContext())->toBe([$exact])
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1);
    $this->artisan('audit:verify')->assertSuccessful();

    // A second run finds nothing, and the proof joins the chain.
    $this->artisan('audit:prune')->doesntExpectOutputToContain('identifying context')->assertSuccessful();
    $this->travel(10)->minutes();
    $this->artisan('audit:seal')->assertSuccessful();
    $this->artisan('audit:verify')->assertSuccessful();
    expect(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1);
});

it('waits for the larger of the maximum age, the security floor and the requested age', function (): void {
    config()->set('audit.security_retention_days', 800);
    config()->set('audit.retention.logs.projects', ['max_age_days' => 900]);
    $kept = [contextRow('projects', 900), contextRow('other', 800)];
    contextRow('projects', 901);
    contextRow('other', 801);

    $this->artisan('activitylog:clean', ['--days' => 901, '--force' => true])
        ->doesntExpectOutputToContain('identifying context')->assertSuccessful();
    $this->artisan('activitylog:clean', ['--force' => true])
        ->expectsOutput('Cleared the identifying context of 2 expired record(s) that keep_latest keeps.')
        ->assertSuccessful();

    expect(idsWithContext())->toBe($kept);
});

it('leaves held entries, erasure proofs and other logs of a named clean alone', function (): void {
    $held = contextRow('auth', 900, attributes: ['retain_until' => now('UTC')->addSecond()]);
    $other = contextRow('projects', 900);
    $proof = contextRow('audit', 900, attributes: ['is_erasure_record' => true]);
    $lapsed = contextRow('auth', 900, attributes: ['retain_until' => now('UTC')]);

    $this->artisan('activitylog:clean', ['log' => 'auth', '--force' => true])
        ->expectsOutput('Cleared the identifying context of 1 expired record(s) that keep_latest keeps.')
        ->assertSuccessful();

    expect(idsWithContext())->toBe([$held, $other])
        ->and(storedContext($lapsed))->toBe(['actor_kind' => 'user'])
        ->and(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(storedContext($proof))->toHaveKey('ip')
        ->and(idsWithContext())->toBe([$held]);
});

it('honours a hold set between the read and the change', function (): void {
    $held = contextRow('auth', 900);
    $cleared = contextRow('auth', 890);
    $hasInterleaved = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($held, &$hasInterleaved): void {
        if (! $hasInterleaved && str_contains($query->sql, 'properties') && str_contains($query->sql, 'order by')) {
            $hasInterleaved = true;
            DB::table('activity_log')->where('id', $held)->update(['retain_until' => now('UTC')->addDay()]);
        }
    });

    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and($hasInterleaved)->toBeTrue()
        ->and(idsWithContext())->toBe([$held])
        ->and(storedContext($cleared))->toBe(['actor_kind' => 'user']);
});

it('skips an entry whose context another process removed meanwhile', function (): void {
    $changed = contextRow('auth', 900);
    $cleared = contextRow('auth', 890);
    $hasInterleaved = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($changed, &$hasInterleaved): void {
        if (! $hasInterleaved && str_contains($query->sql, 'properties') && str_contains($query->sql, 'order by')) {
            $hasInterleaved = true;
            DB::table('activity_log')->where('id', $changed)->update(['properties' => '{"old":{"ip":"192.0.2.7"}}']);
        }
    });

    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(DB::table('activity_log')->where('id', $changed)->value('anonymised_at'))->toBeNull()
        ->and(storedContext($cleared))->toBe(['actor_kind' => 'user']);
});

it('never records proof for entries the purge deletes', function (int $keepLatest, int $clearedRows): void {
    config()->set('audit.retention.keep_latest', $keepLatest);
    config()->set('audit.prune.max_rows_per_run', 1);
    $sameTime = [contextRow('auth', 900), contextRow('auth', 900), contextRow('auth', 900), contextRow('auth', 899)];

    $cleared = 0;
    $runs = 0;

    do {
        $result = Audit::prune();
        $cleared += $result->clearedContextRows;
        $runs++;
    } while ($result->hasRemainingWork && $runs < 10);

    expect($cleared)->toBe($clearedRows)
        ->and(DB::table('activity_log')->where('is_erasure_record', false)->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())
        ->toBe($keepLatest === 0 ? [] : array_slice($sameTime, -$keepLatest));
})->with([[0, 0], [1, 1], [2, 2], [3, 3]]);

it('removes only configured top-level keys and preserves the rest of the document', function (string $stored, ?string $expected): void {
    $id = contextRow('auth', 900, $stored);
    $preview = Audit::prune(isDryRun: true);
    $result = Audit::prune();
    $properties = DB::table('activity_log')->where('id', $id)->value('properties');

    expect($result->hasRemainingWork)->toBeFalse()
        ->and($result->clearedContextRows)->toBe(json_decode($stored) == json_decode((string) $expected) ? 0 : 1)
        ->and($preview)->toEqual($result)
        ->and(json_decode((string) $properties))->toEqual(json_decode((string) $expected));
})->with([
    'empty values' => ['{"ip":null,"a":{}}', '{"a":{}}'],
    'only context' => ['{"ip":"192.0.2.7"}', '{}'],
    // Not as json_encode() writes it: an unchanged document must keep its text.
    'nested key' => ['{"name":"Zoë","old":{"ip":"192.0.2.7"}}', '{"name":"Zoë","old":{"ip":"192.0.2.7"}}'],
    'value and list' => ['["ip"]', '["ip"]'],
    'null byte in a value' => ['{"ip":"192.0.2.7","typed":"a\u0000b"}', '{"typed":"a\u0000b"}'],
]);

it('leaves properties PHP cannot read untouched', function (): void {
    $stored = '{"ip": "192.0.2.7", "amount": 3, "\u0000key": 1}';
    $id = contextRow('auth', 900, $stored);
    $before = DB::table('activity_log')->find($id);

    expect(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, false, []))
        ->and(DB::table('activity_log')->find($id))->toEqual($before);
});

it('previews each entry and each proof once when the context pass starts and takes several turns', function (int $maxRowsPerRun, int $proofsBeforeCaps): void {
    config()->set('audit.prune.max_rows_per_run', $maxRowsPerRun);
    config()->set('audit.prune.chunk_size', 2);
    config()->set('audit.retention', ['keep_latest' => 3, 'max_rows' => 4, 'logs' => ['audit' => ['max_rows' => 1], 'auth' => ['max_rows' => 3]]]);
    contextRow('audit', 10);
    foreach (range(1, 3) as $row) {
        contextRow('auth', 900 + $row);
    }
    // Two passes for each log, then the table cap: the context pass is the sixth.
    Cache::put('qiick:audit:retention-next-pass:'.hash('sha256', serialize([DB::connection()->getDatabaseName(), 'activity_log', null])), 5);

    $preview = Audit::prune(isDryRun: true);

    expect($preview->clearedContextRows)->toBe(3)
        ->and($preview->hasRemainingWork)->toBeFalse()
        // The proofs join the audit log and the table, but not the auth log.
        ->and(array_map(fn (RetentionCapExceededEvent $cap): array => [$cap->logName, $cap->excessRows], $preview->unmetCaps))
        ->toBe([['audit', $proofsBeforeCaps], [null, $proofsBeforeCaps]])
        ->and(Audit::prune())->toEqual($preview);
})->with([[12, 1], [24, 2]]);

it('previews live runs from any starting pass', function (int $seed): void {
    $random = new Randomizer(new Mt19937($seed));
    config()->set('audit.prune.chunk_size', $random->getInt(1, 4));
    config()->set('audit.prune.max_rows_per_run', $random->getInt(1, 12));
    config()->set('audit.retention.keep_latest', $random->getInt(1, 6));

    // The even seeds also have caps, which delete in the same runs.
    if ($seed % 2 === 0) {
        config()->set('audit.retention.max_age_days', 900);
        config()->set('audit.retention.max_rows', $random->getInt(15, 30));
        config()->set('audit.retention.logs.projects.max_rows', $random->getInt(2, 8));
        // The proofs of cleared context join this log.
        config()->set('audit.retention.logs.audit.max_rows', $random->getInt(2, 8));
    }

    foreach (range(1, 40) as $row) {
        contextRow(
            ['auth', 'projects', 'audit', null][$random->getInt(0, 3)],
            $random->getInt(300, 1000),
            [[...EXPIRING_CONTEXT, 'a' => 1], ['old' => ['ip' => '192.0.2.7']], ['a' => 1]][$random->getInt(0, 2)],
            ['retain_until' => $random->getInt(1, 8) === 1 ? now('UTC')->addDay() : null],
        );
    }

    $runs = 0;

    do {
        $preview = Audit::prune(isDryRun: true);
        $result = Audit::prune();
        expect($result)->toEqual($preview);
        $runs++;
    } while ($result->hasRemainingWork && $runs < 60);

    expect($result->hasRemainingWork)->toBeFalse();
})->with(range(1, 12));

it('verifies the chain while another session clears context', function (): void {
    if (DB::getDriverName() === 'sqlite') {
        $this->markTestSkipped('Needs two sessions on a server engine.');
    }

    foreach (range(1, 3) as $row) {
        contextRow('auth', 900 + $row);
    }
    $this->artisan('audit:seal')->assertSuccessful();
    $connectionName = DB::getDefaultConnection();
    config()->set('database.connections.second_session', config("database.connections.{$connectionName}"));
    $cleared = null;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$cleared, $connectionName): void {
        // Right after the proofs were read and before the rows are.
        if ($cleared !== null || ! str_contains($query->sql, 'is_erasure_record')) {
            return;
        }

        $cleared = 0;
        DB::setDefaultConnection('second_session');

        try {
            $cleared = Audit::prune()->clearedContextRows;
        } finally {
            DB::setDefaultConnection($connectionName);
        }
    });

    $this->artisan('audit:verify')->expectsOutputToContain('Verified 3 rows')->assertSuccessful();
    expect($cleared)->toBe(3);
    $this->artisan('audit:verify')->assertSuccessful();
    DB::purge('second_session');
});

it('uses the configured keys, and an empty list keeps the context', function (): void {
    $id = contextRow('auth', 900, ['ip' => '192.0.2.7', 'typed-phone' => '1', 'typedXphone' => '2']);
    config()->set('audit.retention.context_keys', []);
    expect(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, false, []));

    config()->set('audit.retention.context_keys', ['typed-phone']);
    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(storedContext($id))->toBe(['ip' => '192.0.2.7', 'typedXphone' => '2']);
});

it('defaults the keys for a published policy without them', function (): void {
    config()->set('audit.retention', ['max_age_days' => 500]);
    $id = contextRow('auth', 900);

    $this->artisan('audit:prune')
        ->expectsOutput('Cleared the identifying context of 1 expired rows that keep_latest keeps.')
        ->assertSuccessful();
    expect(storedContext($id))->toBe(['actor_kind' => 'user']);
});

it('shares the row budget with the deletions', function (): void {
    config()->set('audit.prune.max_rows_per_run', 2);
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention.keep_latest', 5);
    foreach (range(1, 4) as $row) {
        contextRow('auth', 950 - $row);
    }
    foreach (range(1, 6) as $row) {
        contextRow('projects', 450 - $row, null);
    }

    $first = Audit::prune();
    expect($first->generalRows)->toBe(1)
        ->and($first->clearedContextRows)->toBe(1)
        ->and($first->hasRemainingWork)->toBeTrue()
        ->and(count(idsWithContext()))->toBe(3);

    $second = Audit::prune();
    expect($second->clearedContextRows)->toBe(2)->and($second->hasRemainingWork)->toBeTrue()
        ->and(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, false, [], 1))
        ->and(idsWithContext())->toBe([]);
});

it('previews no more context than one run clears', function (): void {
    config()->set('audit.prune.max_rows_per_run', 2);
    foreach (range(1, 3) as $row) {
        contextRow('auth', 900);
    }

    expect(Audit::prune(isDryRun: true))->toEqual(new RetentionPurgeResultData(0, 0, true, [], 2))
        ->and(count(idsWithContext()))->toBe(3)
        ->and(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, true, [], 2))
        ->and(count(idsWithContext()))->toBe(1)
        // Both runs stopped at the row budget, not by retrying the pass over and over.
        ->and(PurgeClock::$reads)->toBeLessThan(100);
});

it('rolls a batch back when the deadline passes before its proof is written', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 1);
    contextRow('auth', 900);
    $second = contextRow('auth', 890);
    $this->artisan('audit:seal')->assertSuccessful();
    $hasDelayed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($second, &$hasDelayed): void {
        if (! $hasDelayed && str_starts_with($query->sql, 'update') && in_array($second, $query->bindings, true)) {
            $hasDelayed = true;
            PurgeClock::advance(seconds: 1);
        }
    });

    expect(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, true, [], 1))
        ->and($hasDelayed)->toBeTrue()
        ->and(idsWithContext())->toBe([$second]);
    $this->artisan('audit:verify')->assertSuccessful();
    expect(Audit::prune()->clearedContextRows)->toBe(1);
    $this->artisan('audit:verify')->assertSuccessful();
});

it('clears one batch when the first reads used up the time budget, then stops', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 1);
    contextRow('auth', 900);
    $second = contextRow('auth', 890);
    $hasDelayed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasDelayed): void {
        if (! $hasDelayed && str_contains($query->sql, 'select distinct')) {
            $hasDelayed = true;
            PurgeClock::advance(seconds: 1);
        }
    });

    expect(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, true, [], 1))
        ->and(idsWithContext())->toBe([$second]);
});

const NESTED_CONTEXT = ['old' => ['ip' => '192.0.2.7']];

/** The query that selects a batch, not the ones that then read its entries. */
function isContextBatch(string $sql): bool
{
    return preg_match('/order by .created_at. asc/', $sql) === 1 && str_contains($sql, 'properties');
}

it('counts entries without clearable context and resumes after them at the next run', function (): void {
    config()->set('audit.prune.max_rows_per_run', 10);
    config()->set('audit.prune.chunk_size', 4);
    foreach (range(1, 25) as $row) {
        contextRow('auth', 950 - $row, NESTED_CONTEXT);
    }
    $behind = contextRow('auth', 900);

    foreach ([[0, true], [0, true], [1, false]] as [$cleared, $hasRemainingWork]) {
        $preview = Audit::prune(isDryRun: true);
        expect($preview)->toEqual(new RetentionPurgeResultData(0, 0, $hasRemainingWork, [], $cleared))
            ->and(Audit::prune())->toEqual($preview);
    }

    expect(storedContext($behind))->toBe(['actor_kind' => 'user']);

    // The scan reached the end, so the next run starts over and finds an entry before the skipped ones.
    $before = contextRow('auth', 960);
    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(storedContext($before))->toBe(['actor_kind' => 'user']);
});

it('clears a completed context cursor while deletion work remains', function (): void {
    config()->set('audit.prune.max_rows_per_run', 3);
    config()->set('audit.retention.logs.projects.keep_latest', 0);
    contextRow('auth', 950, NESTED_CONTEXT);
    contextRow('auth', 949, NESTED_CONTEXT);

    foreach (range(1, 8) as $row) {
        contextRow('projects', 500 - $row, null);
    }

    $cacheKey = 'qiick:audit:retention-next-pass:'.hash('sha256', serialize([DB::connection()->getDatabaseName(), 'activity_log', null])).':context';

    expect(Audit::prune()->hasRemainingWork)->toBeTrue()
        ->and(Cache::has($cacheKey))->toBeTrue()
        ->and(Audit::prune()->hasRemainingWork)->toBeTrue()
        ->and(Cache::has($cacheKey))->toBeFalse();
});

it('stops at the deadline between batches without clearable context', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 2);
    foreach (range(1, 6) as $row) {
        contextRow('auth', 950 - $row, NESTED_CONTEXT);
    }
    $behind = contextRow('auth', 900);
    $batches = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$batches): void {
        if (isContextBatch($query->sql)) {
            $batches++;
            PurgeClock::advance(seconds: 1);
        }
    });

    foreach (range(1, 3) as $run) {
        expect(Audit::prune())->toEqual(new RetentionPurgeResultData(0, 0, true, []))
            ->and($batches)->toBe($run);
    }

    // The fourth batch is the first with context: the deadline is not enforced before it is cleared.
    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(storedContext($behind))->toBe(['actor_kind' => 'user']);
});

it('ignores a stored context cursor of other keys or of another shape', function (mixed $cursor): void {
    $id = contextRow('auth', 900);
    Cache::put('qiick:audit:retention-next-pass:'.hash('sha256', serialize([DB::connection()->getDatabaseName(), 'activity_log', null])).':context', $cursor);

    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and(storedContext($id))->toBe(['actor_kind' => 'user']);
})->with([
    'other keys' => [[['ip'], 999, '2026-12-01 00:00:00']],
    'no list' => ['999'],
    'short list' => [[array_keys(EXPIRING_CONTEXT)]],
    'invalid id' => [[array_keys(EXPIRING_CONTEXT), 1.5, '2026-12-01 00:00:00']],
    'invalid date' => [[array_keys(EXPIRING_CONTEXT), 999, 20261201]],
]);

it('resumes after skipped entries when a later batch fails, and reads that batch again', function (): void {
    config()->set('audit.prune.chunk_size', 1);
    contextRow('auth', 950, NESTED_CONTEXT);
    $failing = contextRow('auth', 940);
    $hasFailed = false;
    $batches = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasFailed, &$batches): void {
        if (isContextBatch($query->sql)) {
            $batches++;
        }

        if (! $hasFailed && str_starts_with($query->sql, 'update')) {
            $hasFailed = true;

            throw new RuntimeException('Simulated lock timeout.');
        }
    });

    expect(fn () => Audit::prune())->toThrow(RuntimeException::class, 'Simulated lock timeout.');
    $batches = 0;
    expect(Audit::prune()->clearedContextRows)->toBe(1)
        ->and($batches)->toBe(2)
        ->and(storedContext($failing))->toBe(['actor_kind' => 'user']);
});
