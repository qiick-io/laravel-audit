<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Erasure\OrganisationScopeUnsupportedException;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Events\SubjectErasedEvent;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\Models\UuidKeyedRecord;

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

/**
 * @param  array<string, mixed>  $attributes
 */
function seedFleetActivity(array $attributes): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'event' => 'updated',
        'description' => 'Account settings changed',
        'created_at' => '2026-11-25 12:00:00',
        ...$attributes,
    ]);
}

it('reports exactly which evidence it touched and which cleartext references it kept', function (): void {
    $userId = '420000';
    $publicId = (string) Str::uuid();
    $principalId = 'adadefad-cafe-401a-8cfa-00badca11ded';
    $tenantId = (string) Str::uuid();
    $historical = seedFleetActivity([
        'subject_type' => AuthenticatableRecord::class,
        'subject_id' => $userId,
        'causer_type' => 'principal',
        'causer_id' => strtoupper($principalId),
        'organisation_id' => $tenantId,
        'description' => "ada@example.test used {$principalId}",
    ]);
    $current = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => $userId,
        'organisation_id' => $tenantId,
        'description' => 'ada@example.test changed settings',
    ]);
    $principalOnly = seedFleetActivity([
        'causer_type' => 'principal',
        'causer_id' => strtoupper($principalId),
        'organisation_id' => $tenantId,
        'description' => 'ada@example.test signed in',
    ]);
    $subjectOnly = seedFleetActivity([
        'subject_type' => 'principal',
        'subject_id' => 'ADADEFAD-CAFE-401a-8cfa-00badca11ded',
        'organisation_id' => $tenantId,
        'description' => 'ada@example.test signed in again',
    ]);
    $unscoped = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => $userId,
        'description' => 'ada@example.test signed in without an organisation',
    ]);
    $otherType = seedFleetActivity(['causer_type' => 'document', 'causer_id' => $userId, 'organisation_id' => $tenantId]);
    $eraser = app(AuditEraser::class);

    Event::fake([SubjectErasedEvent::class, ActivityAnonymisedEvent::class]);
    $predicted = $eraser->erase($userId, $publicId, AuditEraser::DELETE, [$principalId], ['ada@example.test'], $tenantId, dryRun: true);
    Event::assertNothingDispatched();
    expect(DB::table('activity_log')->whereNotNull('anonymised_at')->count())->toBe(0);

    $report = $eraser->erase($userId, $publicId, AuditEraser::DELETE, [strtoupper($principalId)], ['ada@example.test'], $tenantId);

    expect($report->changed())->toBe(4)
        ->and($report->stores)->toBe($predicted->stores)
        ->and($report->stores)->toBe([
            'activity_log' => ['deleted' => 0, 'anonymised' => 4, 'kept' => 4, 'reason' => 'legal_obligation'],
            'cleartext:activity_log.subject_id' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 2, 'reason' => 'legal_obligation'],
            'cleartext:activity_log.causer_id' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 3, 'reason' => 'legal_obligation'],
            'cleartext:activity_log.subject_morph_uuid' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 0, 'reason' => null],
            'cleartext:activity_log.causer_morph_uuid' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 0, 'reason' => null],
            'cleartext:activity_log.actor_principal_public_id' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 0, 'reason' => null],
            'cleartext:activity_log.owner_principal_public_id' => ['deleted' => 0, 'anonymised' => 0, 'kept' => 0, 'reason' => null],
        ])
        ->and(DB::table('activity_log')->whereNotNull('anonymised_at')->orderBy('id')->pluck('id')->all())->toBe([$historical, $current, $principalOnly, $subjectOnly])
        ->and(DB::table('activity_log')->where('id', $historical)->value('description'))->toBe('erased used erased')
        ->and(DB::table('activity_log')->where('id', $historical)->value('causer_id'))->toBe(strtoupper($principalId))
        ->and(DB::table('activity_log')->where('id', $unscoped)->value('description'))->toBe('ada@example.test signed in without an organisation')
        ->and(DB::table('activity_log')->where('id', $otherType)->exists())->toBeTrue()
        ->and($eraser->erase($userId, $publicId, AuditEraser::DELETE, [$principalId], ['ada@example.test'], $tenantId)->changed())->toBe(0);

    Event::assertDispatched(SubjectErasedEvent::class, fn (SubjectErasedEvent $event): bool => $event->report === $report);
    Event::assertNotDispatched(ActivityAnonymisedEvent::class);
});

it('unlinks a creator from another person’s activity without redacting the other person', function (): void {
    $creatorPublicId = (string) Str::uuid();
    $credentialId = (string) Str::uuid();
    $creatorOnly = seedFleetActivity([
        'causer_type' => 'principal',
        'causer_id' => (string) Str::uuid(),
        'properties' => json_encode([
            'api_key_created_by' => strtoupper($creatorPublicId),
            'api_key_id' => (string) Str::uuid(),
            'api_key_prefix' => 'OTHER',
            'email' => 'someone-else@example.test',
        ], JSON_THROW_ON_ERROR),
        'description' => 'someone-else@example.test used a key created by Ada Lovelace',
    ]);
    $credentialOnly = seedFleetActivity([
        'properties' => json_encode([
            'api_key_id' => $credentialId,
            'api_key_prefix' => 'KEY-DETAIL',
        ], JSON_THROW_ON_ERROR),
    ]);

    $report = app(AuditEraser::class)->erase('420000', $creatorPublicId, AuditEraser::ANONYMISE, [$credentialId], ['Ada Lovelace']);

    expect($report->changed())->toBe(2)
        ->and(DB::table('activity_log')->where('id', $creatorOnly)->value('description'))
        ->toBe('someone-else@example.test used a key created by Ada Lovelace')
        ->and(json_decode(DB::table('activity_log')->where('id', $creatorOnly)->value('properties'), true, flags: JSON_THROW_ON_ERROR))
        ->toMatchArray(['api_key_created_by' => 'erased', 'api_key_prefix' => 'OTHER', 'email' => 'someone-else@example.test'])
        ->and(json_decode(DB::table('activity_log')->where('id', $credentialOnly)->value('properties'), true, flags: JSON_THROW_ON_ERROR))
        ->toBe(['api_key_id' => 'erased', 'api_key_prefix' => 'erased']);
});

it('preserves a legacy name identifier that overlaps the shared tombstone', function (string $identifier): void {
    $activityId = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => '420000',
        'description' => "{$identifier} changed settings for Edmund",
        'properties' => '{"name":"Edmund"}',
    ]);
    $eraser = app(AuditEraser::class);
    $publicId = (string) Str::uuid();

    expect($eraser->erase('420000', $publicId, AuditEraser::ANONYMISE, identifiers: [$identifier])->changed())->toBe(1)
        ->and(DB::table('activity_log')->where('id', $activityId)->value('description'))->toBe("{$identifier} changed settings for Edmund")
        ->and($eraser->erase('420000', $publicId, AuditEraser::ANONYMISE, identifiers: [$identifier])->changed())->toBe(0);
})->with(['Ed', 'ERASED']);

it('scrubs request data and the person\'s identifiers when the API key is the only link, keeping other subject attributes', function (): void {
    $credentialId = (string) Str::uuid();
    $activityId = seedFleetActivity([
        'subject_type' => 'invoice',
        'subject_id' => '77',
        'description' => 'Invoice updated by ada@example.test or +39 333 123 4567',
        'properties' => json_encode([
            'api_key_id' => $credentialId,
            'api_key_prefix' => 'KEY-DETAIL',
            'ip' => '203.0.113.9',
            'user_agent' => 'AdaBot/1.0',
        ], JSON_THROW_ON_ERROR),
        // Person's email in old (identifier) vs invoice label that must stay.
        'attribute_changes' => json_encode([
            'old' => ['email' => 'ada@example.test', 'label' => 'Acme invoice'],
        ], JSON_THROW_ON_ERROR),
    ]);
    $eraser = app(AuditEraser::class);
    $publicId = (string) Str::uuid();

    $report = $eraser->erase(
        '420000',
        $publicId,
        AuditEraser::ANONYMISE,
        [$credentialId],
        identifiers: ['ada@example.test', '+39 333 123 4567'],
    );
    expect($report->stores['activity_log'])->toBe([
        'deleted' => 0,
        'anonymised' => 1,
        'kept' => 1,
        'reason' => 'legal_obligation',
    ]);

    $row = DB::table('activity_log')->where('id', $activityId)->first();
    expect($row->description)->toBe('Invoice updated by erased or erased')
        ->and(json_decode($row->properties, true, flags: JSON_THROW_ON_ERROR))
        ->toMatchArray(['api_key_id' => 'erased', 'api_key_prefix' => 'erased', 'ip' => 'erased', 'user_agent' => 'erased'])
        ->and(json_decode($row->attribute_changes, true, flags: JSON_THROW_ON_ERROR))->toBe([
            'old' => ['email' => 'erased', 'label' => 'Acme invoice'],
        ])
        ->and($eraser->erase('420000', $publicId, AuditEraser::ANONYMISE, [$credentialId])->changed())->toBe(0);
});

it('allows other InnoDB sessions to append and update unrelated activity during erasure', function (): void {
    if (! in_array(DB::getDriverName(), ['mysql', 'mariadb'], true)) {
        $this->markTestSkipped('Requires two InnoDB sessions in REPEATABLE READ.');
    }

    $credentialId = (string) Str::uuid();
    $unrelatedId = seedFleetActivity(['description' => 'Unrelated event']);
    $activityId = seedFleetActivity([
        'description' => 'Invoice updated by ada@example.test',
        'properties' => json_encode(['api_key_id' => $credentialId], JSON_THROW_ON_ERROR),
    ]);
    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.eraser_writer', config("database.connections.{$defaultConnection}"));
    $eraserConnection = DB::connection();
    $writer = DB::connection('eraser_writer');
    $eraserConnection->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    $writer->statement('SET SESSION innodb_lock_wait_timeout = 1');
    $eraserConnection->beginTransaction();

    try {
        expect(app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, [$credentialId])->changed())->toBe(1);

        expect($writer->table('activity_log')->where('id', $unrelatedId)->update(['description' => 'Unrelated writer']))
            ->toBe(1)
            ->and($writer->table('activity_log')->insert([
                'public_id' => (string) Str::uuid7(),
                'description' => 'A new audit event',
                'created_at' => '2026-11-25 12:00:00',
            ]))->toBeTrue();
        expect(fn () => $writer->table('activity_log')->where('id', $activityId)->update(['description' => 'Conflicting writer']))
            ->toThrow(QueryException::class, 'Lock wait timeout');
    } finally {
        $eraserConnection->rollBack();
        DB::purge('eraser_writer');
    }
});

/*
 * `properties IS NOT NULL` admits ordinary metadata rows. Ownership must be decided unlocked; only eligible ids take
 * FOR UPDATE. Holding a lock on an unrelated `{"source":"web"}` row must not
 * abort a credential erasure under a short lock_timeout.
 */
it('completes when another session holds a lock on an unrelated properties row', function (): void {
    if (in_array(DB::getDriverName(), ['sqlite'], true)) {
        $this->markTestSkipped('Needs two sessions on a server engine.');
    }

    $credentialId = (string) Str::uuid();
    $unrelatedId = seedFleetActivity([
        'description' => 'Unrelated event',
        'properties' => json_encode(['source' => 'web'], JSON_THROW_ON_ERROR),
    ]);
    $matchingId = seedFleetActivity([
        'description' => 'Invoice updated by ada@example.test',
        'properties' => json_encode(['api_key_id' => $credentialId], JSON_THROW_ON_ERROR),
    ]);

    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.unrelated_locker', config("database.connections.{$defaultConnection}"));
    DB::purge('unrelated_locker');
    $locker = DB::connection('unrelated_locker');
    $locker->beginTransaction();

    try {
        $locker->table('activity_log')->where('id', $unrelatedId)->lockForUpdate()->first();

        DB::connection()->statement(DB::getDriverName() === 'pgsql'
            ? "SET lock_timeout = '250ms'"
            : 'SET SESSION innodb_lock_wait_timeout = 1');

        $report = app(AuditEraser::class)->erase(
            '420000',
            (string) Str::uuid(),
            AuditEraser::ANONYMISE,
            [$credentialId],
        );

        expect($report->changed())->toBe(1)
            ->and(json_decode((string) DB::table('activity_log')->where('id', $matchingId)->value('properties'), true, flags: JSON_THROW_ON_ERROR))
            ->toMatchArray(['api_key_id' => 'erased'])
            ->and(json_decode((string) DB::table('activity_log')->where('id', $unrelatedId)->value('properties'), true, flags: JSON_THROW_ON_ERROR))
            ->toBe(['source' => 'web']);
    } finally {
        $locker->rollBack();
        DB::purge('unrelated_locker');
    }
});

it('continues to the next candidate when retention removes a row before it is locked', function (): void {
    $attributes = ['causer_type' => 'user', 'causer_id' => '420000', 'description' => 'Ed changed settings'];
    $purgedId = seedFleetActivity($attributes);
    $remainingId = seedFleetActivity($attributes);
    $hasPurged = false;
    DB::listen(function (QueryExecuted $query) use (&$hasPurged, $purgedId): void {
        // After the page read, not after the size query before it.
        if (! $hasPurged && str_starts_with(strtolower($query->sql), 'select') && str_contains($query->sql, 'activity_log') && ! str_contains($query->sql, 'row_bytes')) {
            $hasPurged = true;
            $query->connection->table('activity_log')->where('id', $purgedId)->delete();
        }
    });

    $report = app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE);

    expect($hasPurged)->toBeTrue()
        ->and($report->changed())->toBe(1)
        ->and(DB::table('activity_log')->where('id', $remainingId)->whereNotNull('anonymised_at')->exists())->toBeTrue();
});

it('refuses a scoped run if the audit table cannot filter by organisation', function (): void {
    Schema::table('activity_log', function ($table): void {
        $table->dropIndex('activity_log_organisation_created_at');
    });
    Schema::table('activity_log', function ($table): void {
        $table->dropColumn('organisation_id');
    });
    $activityId = seedFleetActivity(['causer_type' => 'user', 'causer_id' => '420000', 'description' => 'Ada Lovelace changed settings']);

    expect(fn () => app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, identifiers: ['Ada Lovelace'], organisationId: (string) Str::uuid()))
        ->toThrow(OrganisationScopeUnsupportedException::class);
    expect(DB::table('activity_log')->where('id', $activityId)->value('description'))->toBe('Ada Lovelace changed settings');
});

it('keeps scanning if the first retained row was already scrubbed', function (): void {
    $erasedRow = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => '420000',
        'description' => 'erased changed settings',
        'anonymised_at' => '2026-11-26 07:00:00',
    ]);
    $remainingRow = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => '420000',
        'description' => 'ada@example.test signed in',
    ]);

    $report = app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test']);

    expect($report->changed())->toBe(1)
        ->and($report->stores['activity_log']['kept'])->toBe(2)
        ->and(DB::table('activity_log')->where('id', $erasedRow)->value('anonymised_at'))->toBe('2026-11-26 07:00:00')
        ->and(DB::table('activity_log')->where('id', $remainingRow)->value('description'))->toBe('erased signed in');
});

it('writes the shared tombstone literally in text and JSON', function (): void {
    config()->set('audit.erasure_tombstone', '[erased-$1]');
    $activityId = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => '420000',
        'description' => 'Ada Lovelace used ada@example.test',
        'properties' => json_encode(['first_name' => 'Ada'], JSON_THROW_ON_ERROR),
    ]);

    app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, identifiers: ['ada@example.test']);

    $activity = DB::table('activity_log')->where('id', $activityId)->first();
    expect($activity->description)->toBe('Ada Lovelace used [erased-$1]')
        ->and(json_decode($activity->properties, true, flags: JSON_THROW_ON_ERROR))->toBe(['first_name' => '[erased-$1]']);
});

it('requires direct, fleet and export selection on the one public contract', function (): void {
    $contract = new ReflectionClass(AuditAnonymiserContract::class);

    expect($contract->hasMethod('anonymise'))->toBeTrue()
        ->and($contract->hasMethod('anonymiseForErasure'))->toBeTrue()
        ->and($contract->hasMethod('ownedRowsForExport'))->toBeTrue();
});

it('validates the snapshot and deployment configuration before reading audit rows', function (): void {
    $eraser = app(AuditEraser::class);
    $publicId = (string) Str::uuid();

    expect(fn () => $eraser->erase('420000', $publicId, AuditEraser::DELETE, [123]))
        ->toThrow(InvalidArgumentException::class)
        ->and(fn () => $eraser->erase('  ', $publicId, AuditEraser::DELETE))
        ->toThrow(InvalidArgumentException::class)
        ->and(fn () => $eraser->erase('420000', $publicId, AuditEraser::DELETE, organisationId: 'wrong-org'))
        ->toThrow(InvalidArgumentException::class);

    config()->set('auth.providers.users.model', stdClass::class);
    expect(fn () => $eraser->erase('420000', $publicId, AuditEraser::DELETE))
        ->toThrow(LogicException::class, 'Audit erasure requires an Eloquent model');

    config()->set('audit.erasure_tombstone', ['bad-config']);
    expect(fn () => $eraser->erase('420000', $publicId, AuditEraser::DELETE))
        ->toThrow(LogicException::class, 'The audit erasure tombstone must be a string.');
});

it('rethrows a database failure without exposing the statement or bound values', function (): void {
    $publicId = (string) Str::uuid();
    $connection = DB::connection();
    $isArmed = true;
    $connection->beforeExecuting(function (string $sql) use ($connection, $publicId, &$isArmed): void {
        if ($isArmed) {
            $isArmed = false;

            throw new QueryException($connection->getName(), $sql, [$publicId], new RuntimeException('SQL failed'));
        }
    });

    try {
        app(AuditEraser::class)->erase('420000', $publicId, AuditEraser::DELETE);
        test()->fail('The query failure was swallowed.');
    } catch (RuntimeException $exception) {
        expect($exception->getMessage())->toBe('The audit erasure could not complete a database operation.')
            ->and($exception->getPrevious())->toBeNull();
    }
});

it('rolls back if the audit connection cannot register its after-commit event', function (): void {
    $activityId = seedFleetActivity([
        'causer_type' => 'user',
        'causer_id' => '420000',
        'description' => 'Ada Lovelace signed in',
    ]);
    $connection = DB::connection();
    $connection->unsetTransactionManager();

    try {
        expect(fn () => app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, identifiers: ['Ada Lovelace']))
            ->toThrow(RuntimeException::class, 'The erasure transaction is not tracked by the transactions manager.');
    } finally {
        $connection->setTransactionManager(app('db.transactions'));
    }

    expect(DB::table('activity_log')->where('id', $activityId)->value('description'))->toBe('Ada Lovelace signed in');
});

it('reports deleted and anonymised counts together', function (): void {
    $report = new ErasureReport('qiick/laravel-audit', AuditEraser::DELETE, false, [
        'first' => ['deleted' => 3, 'anonymised' => 1, 'kept' => 1, 'reason' => 'legal_obligation'],
        'second' => ['deleted' => 2, 'anonymised' => 5, 'kept' => 5, 'reason' => 'legal_obligation'],
    ]);

    expect($report->changed())->toBe(11);
});

it('finds the person\'s rows by the principal columns and reports the principal ids it kept', function (): void {
    $userId = '420000';
    $publicId = (string) Str::uuid();
    $agentPrincipal = '0193a3b0-7c1d-7000-8000-00000000a6e7';
    $actedThroughAgent = seedFleetActivity([
        'actor_principal_public_id' => $agentPrincipal,
        'description' => 'ada@example.test asked the agent',
    ]);
    $ownedAgent = seedFleetActivity([
        'actor_principal_public_id' => '0193a3b0-7c1d-7000-8000-0000000000b0',
        'owner_principal_public_id' => strtolower($publicId),
        'description' => 'ada@example.test agent ran',
    ]);
    // The same agent, shared, acting for somebody else: never the person's row.
    $sharedAgentForAnotherOwner = seedFleetActivity([
        'actor_principal_public_id' => $agentPrincipal,
        'owner_principal_public_id' => '0193a3b0-7c1d-7000-8000-0000000000b1',
        'description' => 'Bob asked the agent',
        'properties' => json_encode(['email' => 'bob@example.com'], JSON_THROW_ON_ERROR),
    ]);
    $unrelated = seedFleetActivity([
        'actor_principal_public_id' => '0193a3b0-7c1d-7000-8000-0000000000b0',
        'description' => 'ada@example.test is only named',
    ]);

    $report = app(AuditEraser::class)->erase($userId, strtoupper($publicId), AuditEraser::ANONYMISE, [strtoupper($agentPrincipal)], ['ada@example.test']);

    expect($report->stores['cleartext:activity_log.actor_principal_public_id'])->toBe(['deleted' => 0, 'anonymised' => 0, 'kept' => 1, 'reason' => 'legal_obligation'])
        ->and($report->stores['cleartext:activity_log.owner_principal_public_id'])->toBe(['deleted' => 0, 'anonymised' => 0, 'kept' => 1, 'reason' => 'legal_obligation'])
        ->and(DB::table('activity_log')->where('id', $actedThroughAgent)->first(['description', 'actor_principal_public_id']))
        ->toEqual((object) ['description' => 'erased asked the agent', 'actor_principal_public_id' => $agentPrincipal])
        ->and(DB::table('activity_log')->where('id', $ownedAgent)->value('description'))->toBe('erased agent ran')
        ->and(DB::table('activity_log')->where('id', $unrelated)->value('description'))->toBe('ada@example.test is only named')
        ->and(DB::table('activity_log')->where('id', $sharedAgentForAnotherOwner)->first(['description', 'anonymised_at']))
        ->toEqual((object) ['description' => 'Bob asked the agent', 'anonymised_at' => null])
        ->and(json_decode((string) DB::table('activity_log')->where('id', $sharedAgentForAnotherOwner)->value('properties'), true))->toBe(['email' => 'bob@example.com']);
});

it('matches the user by morph alias and class name once each', function (bool $hasMorphMap, array $expectedMorphTypes): void {
    if (! $hasMorphMap) {
        Relation::morphMap([], false);
    }

    $capturedMorphTypes = [];
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('anonymiseForErasure')->once()->andReturnUsing(
        function (mixed $activityModel, ErasureSubjectData $subject) use (&$capturedMorphTypes): ErasureReport {
            $capturedMorphTypes = array_map(fn (MorphReferenceData $ref): string => $ref->type, $subject->refs);

            return new ErasureReport('qiick/laravel-audit', AuditEraser::ANONYMISE, false, []);
        },
    );
    app()->instance(AuditAnonymiserContract::class, $anonymiser);
    app()->forgetInstance(AuditEraser::class);

    app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect($capturedMorphTypes)->toBe($expectedMorphTypes);
})->with([
    'with a morph map' => [true, ['user', AuthenticatableRecord::class]],
    'without one, the class name only once' => [false, [AuthenticatableRecord::class]],
]);

it('looks up ownership without reading unrelated current rows or locking their holds (P6)', function (): void {
    $credentialId = (string) Str::uuid7();
    $personPublicId = (string) Str::uuid7();
    AuditContext::bindCredential(new AuditActorData((new AuthenticatableRecord)->forceFill(['id' => 17]), 'api_key', $credentialId, apiKeyCreatedBy: $personPublicId));
    $activity = activity()->log('credential activity');
    AuditContext::clear();
    $stored = $activity->fresh();
    expect($stored->getRawOriginal('api_key_id'))->toBe($credentialId)
        ->and($stored->getRawOriginal('api_key_created_by'))->toBe($personPublicId);

    foreach (range(1, 25) as $rowNumber) {
        activity()->log("Unrelated activity {$rowNumber}");
    }

    DB::table('activity_log')->where('id', '<>', $activity->getKey())->update(['retain_until' => now('UTC')->addDay()]);

    $ownershipReads = [];
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$ownershipReads): void {
        if (str_starts_with($query->sql, 'select') && str_contains($query->sql, 'activity_log')) {
            $ownershipReads[] = [$query->sql, $query->bindings];
        }
    });

    $eraser = app(AuditEraser::class);
    expect($eraser->erase('42', $personPublicId, AuditEraser::ANONYMISE, [$credentialId])->changed())->toBe(1)
        ->and($activity->fresh()->getProperty('api_key_id'))->toBe('erased')
        ->and($activity->fresh()->getProperty('api_key_created_by'))->toBe('erased')
        ->and($activity->fresh()->getRawOriginal('api_key_id'))->toBeNull()
        ->and($activity->fresh()->getRawOriginal('api_key_created_by'))->toBeNull();

    $candidateRead = collect($ownershipReads)->first(fn (array $query): bool => str_contains($query[0], 'subject_type'));
    expect($candidateRead[0])->toContain('api_key_id', 'api_key_created_by', 'schema_version')
        ->and($candidateRead[1])->toContain($credentialId, $personPublicId, 1)
        ->and(collect($ownershipReads)->pluck(0)->implode(' '))->not->toMatch('/select.+where [^a-z]*retain_until[^a-z]*>/');
});

it('matches current morph UUIDs in any case while retaining their exact stored key', function (): void {
    $publicId = 'adaDEFad-cafe-401a-8cfa-00badca11ded';
    $subject = (new UuidKeyedRecord)->forceFill(['id' => $publicId]);
    $activity = activity()->performedOn($subject)->causedBy($subject)->log('UUID-keyed activity');

    $report = app(AuditEraser::class)->erase('42', strtolower($publicId), AuditEraser::ANONYMISE);
    $stored = $activity->fresh();

    expect($report->changed())->toBe(1)
        ->and($stored->getRawOriginal('subject_id'))->toBe($publicId)
        ->and($stored->getRawOriginal('causer_id'))->toBe($publicId)
        ->and($stored->getRawOriginal('subject_morph_uuid'))->toBe(strtolower($publicId))
        ->and($stored->getRawOriginal('causer_morph_uuid'))->toBe(strtolower($publicId))
        ->and($report->stores['cleartext:activity_log.subject_morph_uuid']['kept'])->toBe(1)
        ->and($report->stores['cleartext:activity_log.causer_morph_uuid']['kept'])->toBe(1);
});

it('retains the indexed credential for its owner when only the subject erases', function (): void {
    $credentialId = (string) Str::uuid7();
    $creatorId = (string) Str::uuid7();
    $subject = (new AuthenticatableRecord)->forceFill(['id' => 42]);
    $actor = (new AuthenticatableRecord)->forceFill(['id' => 17]);
    AuditContext::bindCredential(new AuditActorData($actor, 'api_key', $credentialId, apiKeyCreatedBy: $creatorId));
    $activity = activity()->performedOn($subject)->withProperties(['email' => 'subject@example.test'])->log('subject activity');
    AuditContext::clear();

    $report = app(AuditEraser::class)->erase('42', (string) Str::uuid7(), AuditEraser::ANONYMISE);
    $stored = $activity->fresh();

    expect($report->changed())->toBe(1)
        ->and($stored->getProperty('email'))->toBe('erased')
        ->and($stored->getRawOriginal('api_key_id'))->toBe($credentialId)
        ->and($stored->getRawOriginal('api_key_created_by'))->toBe($creatorId);
});
