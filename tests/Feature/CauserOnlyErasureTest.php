<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * Erasure of a person who only caused a row (they renamed a project, assigned
 * a ticket): the row is evidence about another subject. Their request data and
 * their own identifiers go wherever they appear, the other subject's attributes
 * stay (decision 2026-11-27, docs/decisions). The row's `properties` are the
 * request's context and lose every personal key; the subject's
 * `attribute_changes` lose personal keys only where the person is the subject or
 * the credential, or where the row has no other subject.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

/**
 * @param  array<string, mixed>  $properties
 * @param  array<string, mixed>  $attributeChanges
 */
function seedCausedActivity(string $subjectType, string $subjectId, string $causerId, array $properties, array $attributeChanges): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'default',
        'event' => 'updated',
        'description' => 'Project updated',
        'subject_type' => $subjectType,
        'subject_id' => $subjectId,
        'causer_type' => 'user',
        'causer_id' => $causerId,
        'properties' => json_encode($properties),
        'attribute_changes' => json_encode($attributeChanges),
        'created_at' => '2026-11-25 12:00:00',
    ]);
}

/** @return array<string, mixed> */
// toEqual, not toBe: MySQL's JSON type reorders object keys.
function erasedActivityJson(int $activityId, string $column): array
{
    return json_decode((string) DB::table('activity_log')->where('id', $activityId)->value($column), true);
}

function eraseAda(string $userId): void
{
    app(AuditEraser::class)->erase(
        userId: $userId,
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Ada Lovelace', 'ada@example.test', 'ada.l'],
    );
}

it('keeps the other subject\'s attributes in a row the person only caused', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', ['ip' => '203.0.113.9', 'user_agent' => 'Firefox', 'email' => 'ada@work.test', 'source' => 'settings page'], [
        'attributes' => ['name' => 'Shop', 'username' => 'shop-bot'],
        'old' => ['name' => 'Store'],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'Shop', 'username' => 'shop-bot'],
        'old' => ['name' => 'Store'],
    ])->and(erasedActivityJson($activityId, 'properties'))->toEqual(['ip' => 'erased', 'user_agent' => 'erased', 'email' => 'erased', 'source' => 'settings page']);
});

it('scrubs the person\'s identifiers inside the other subject\'s attributes', function (): void {
    $activityId = seedCausedActivity('ticket', '9', '42', [], [
        'attributes' => ['title' => 'Login broken', 'assigned_to' => 'Ada Lovelace', 'reporter_email' => 'ada@example.test', 'owner' => 'ada.l'],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['title' => 'Login broken', 'assigned_to' => 'erased', 'reporter_email' => 'erased', 'owner' => 'erased'],
    ]);
});

it('scrubs the subject’s personal keys and keeps the causer’s IP address', function (): void {
    $activityId = seedCausedActivity('user', '42', '1', ['ip' => '198.51.100.4'], [
        'attributes' => ['name' => 'Countess', 'username' => 'lovelace', 'role' => 'admin'],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'erased', 'username' => 'erased', 'role' => 'admin'],
    ])->and(erasedActivityJson($activityId, 'properties'))->toEqual(['ip' => '198.51.100.4']);
});

it('keeps the other subject\'s attributes when the person only acted through their API key', function (): void {
    $keyPublicId = (string) Str::uuid();
    // Causer is someone else; only api_key_id links the erased person — still
    // evidence about the project, not about the key holder as subject.
    $activityId = seedCausedActivity('project', '7', '1', ['api_key_id' => $keyPublicId, 'ip' => '203.0.113.9'], [
        'attributes' => ['name' => 'Shop', 'username' => 'shop-bot'],
    ]);

    app(AuditEraser::class)->erase(userId: '42', userPublicId: (string) Str::uuid(), mode: AuditEraser::ANONYMISE, publicIds: [$keyPublicId]);

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'Shop', 'username' => 'shop-bot'],
    ])->and(erasedActivityJson($activityId, 'properties'))->toEqual([
        'api_key_id' => 'erased',
        'ip' => 'erased',
    ]);
});

it('scrubs every personal key in a row the person caused about no other subject', function (): void {
    $activityId = (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'description' => 'Profile exported',
        'causer_type' => 'user',
        'causer_id' => '42',
        'attribute_changes' => json_encode(['attributes' => ['name' => 'Countess']]),
        'created_at' => '2026-11-25 12:00:00',
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual(['attributes' => ['name' => 'erased']]);
});

it('scrubs the person\'s encoded email and numeric phone in old without wiping the subject\'s contacts', function (): void {
    config()->set('audit.personal_keys', ['phone_number']);

    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => [
            'name' => 'Shop',
            'email' => 'shop@example.test',
            'phone_number' => '390212345678',
            'order_reference' => '12345678',
        ],
        'old' => [
            'email' => 'ada%40example.test',
            'phone_number' => 393331234567,
            'name' => 'Store',
        ],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Ada Lovelace', 'ada@example.test', 'ada.l', '393331234567'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => [
            'name' => 'Shop',
            'email' => 'shop@example.test',
            'phone_number' => '390212345678',
            'order_reference' => '12345678',
        ],
        'old' => [
            'email' => 'erased',
            'phone_number' => 'erased',
            'name' => 'Store',
        ],
    ]);
});

it('scrubs a person UUID map key and a unicode-escaped identifier in causer-only attributes', function (): void {
    $personPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => [
            'name' => 'Shop',
            $personPublicId => ['role' => 'owner'],
            'note' => 'contact: ada\u0040example.test',
        ],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: $personPublicId,
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => [
            'name' => 'Shop',
            'note' => 'contact: erased',
        ],
    ])->and(erasedActivityJson($activityId, 'attribute_changes')['attributes'])->not->toHaveKey($personPublicId);
});

it('scrubs numeric JSON object keys without aborting the erasure transaction', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['name' => 'Shop'],
    ]);

    // Object key "42" becomes an int via get_object_vars; must not TypeError.
    DB::table('activity_log')->where('id', $activityId)->update([
        'attribute_changes' => json_encode([
            'attributes' => (object) ['42' => ['name' => 'Ada'], 'name' => 'Shop'],
        ], JSON_THROW_ON_ERROR),
    ]);

    eraseAda('42');

    expect(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->not->toBeNull()
        ->and(erasedActivityJson($activityId, 'attribute_changes')['attributes']['name'])->toBe('Shop');
});

it('scrubs a unicode-escaped space inside an identifier on a causer-only row', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => [
            'name' => 'Shop',
            'note' => 'signed by Ada\\u0020Lovelace',
        ],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => [
            'name' => 'Shop',
            'note' => 'signed by erased',
        ],
    ]);
});

it('scrubs every personal key when the credential row has no other subject', function (): void {
    $keyPublicId = (string) Str::uuid();
    $activityId = (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'description' => 'Exported',
        'properties' => json_encode(['api_key_id' => $keyPublicId], JSON_THROW_ON_ERROR),
        'attribute_changes' => json_encode(['attributes' => ['name' => 'Countess', 'email' => 'ada@example.test']], JSON_THROW_ON_ERROR),
        'created_at' => '2026-11-25 12:00:00',
    ]);

    app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        publicIds: [$keyPublicId],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'erased', 'email' => 'erased'],
    ]);
});

it('scrubs api_key_prefix on a causer-only row even without a matching credential UUID', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [
        'ip' => '203.0.113.9',
        'user_agent' => 'Firefox',
        'api_key_prefix' => 'exc_live_ada',
    ], [
        'attributes' => ['name' => 'Shop'],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'properties'))->toEqual([
        'ip' => 'erased',
        'user_agent' => 'erased',
        'api_key_prefix' => 'erased',
    ])->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'Shop'],
    ]);
});

it('does not rewrite a causer-only row on a second erasure run', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['title' => 'Ticket for ada.l.net'],
    ]);

    $first = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['erased.net', 'ada.l'],
    );
    $afterFirst = erasedActivityJson($activityId, 'attribute_changes');
    $anonymisedAt = DB::table('activity_log')->where('id', $activityId)->value('anonymised_at');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['erased.net', 'ada.l'],
    );

    expect($first->changed())->toBe(1)
        // One pass expands ada.l through .net in a single replacement.
        ->and($afterFirst)->toEqual(['attributes' => ['title' => 'Ticket for erased']])
        ->and($second->changed())->toBe(0)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual($afterFirst)
        ->and(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->toBe($anonymisedAt);
});

it('keeps third-party text when ada.l expands inside a dotted token', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['title' => 'Ticket for ada.l.net, forward to shop@example.test'],
    ]);

    $first = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['erased.net', 'ada.l'],
    );
    $afterFirst = erasedActivityJson($activityId, 'attribute_changes');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['erased.net', 'ada.l'],
    );

    expect($first->changed())->toBe(1)
        ->and($afterFirst)->toEqual([
            'attributes' => ['title' => 'Ticket for erased, forward to shop@example.test'],
        ])
        ->and($second->changed())->toBe(0)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual($afterFirst);
});

it('scrubs an authentic erased.net identifier after the row was anonymised for the subject', function (): void {
    $activityId = seedCausedActivity('user', '99', '42', [], [
        'old' => ['owner' => 'erased.net', 'name' => 'Shop'],
    ]);

    app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Other Person'],
    );

    expect(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->not->toBeNull()
        ->and(erasedActivityJson($activityId, 'attribute_changes')['old']['owner'])->toBe('erased.net');

    $causerPass = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['erased.net'],
    );

    expect($causerPass->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'old' => ['owner' => 'erased', 'name' => 'erased'],
        ]);
});

it('settles pre-ada.l.net in one run without chaining into a second identifier', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['title' => 'pre-ada.l.net'],
    ]);

    $first = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['pre-erased.net', 'ada.l'],
    );
    $afterFirst = erasedActivityJson($activityId, 'attribute_changes');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['pre-erased.net', 'ada.l'],
    );

    expect($first->changed())->toBe(1)
        // One pass: ada.l expands to ada.l.net → pre-erased; no second-token chain.
        ->and($afterFirst)->toEqual(['attributes' => ['title' => 'pre-erased']])
        ->and($second->changed())->toBe(0)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual($afterFirst);
});

it('does not scrub a longer email that only contains the person\'s address as a suffix', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'old' => ['email' => 'billing.ada@example.test', 'name' => 'Store'],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'old' => ['email' => 'billing.ada@example.test', 'name' => 'Store'],
    ]);
});

it('keeps the causer’s API key prefix and IP address when only the subject is erased', function (): void {
    $otherKeyId = (string) Str::uuid();
    $activityId = seedCausedActivity('user', '42', '1', [
        'api_key_id' => $otherKeyId,
        'api_key_prefix' => 'exc_live_bob',
        'ip' => '203.0.113.9',
    ], [
        'attributes' => ['name' => 'Countess'],
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'properties'))->toEqual([
        'api_key_id' => $otherKeyId,
        'api_key_prefix' => 'exc_live_bob',
        'ip' => '203.0.113.9',
    ])->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'erased'],
    ]);
});

it('keeps empty JSON objects as objects when scrubbing another value in the same column', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [
        'ip' => '203.0.113.9',
        'meta' => new stdClass,
    ], [
        'attributes' => ['name' => 'Shop', 'options' => new stdClass],
    ]);

    // Seed with real empty objects (json_encode of stdClass), not PHP arrays.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => json_encode(['ip' => '203.0.113.9', 'meta' => new stdClass], JSON_THROW_ON_ERROR),
        'attribute_changes' => json_encode(['attributes' => ['name' => 'Shop', 'options' => new stdClass]], JSON_THROW_ON_ERROR),
    ]);

    eraseAda('42');

    // Drivers disagree on JSON whitespace (MySQL stores `"meta": {}`); assert
    // the decoded shape so empty objects stay objects, never lists.
    $properties = json_decode((string) DB::table('activity_log')->where('id', $activityId)->value('properties'), false, 512, JSON_THROW_ON_ERROR);
    $changes = json_decode((string) DB::table('activity_log')->where('id', $activityId)->value('attribute_changes'), false, 512, JSON_THROW_ON_ERROR);

    expect($properties->meta)->toBeInstanceOf(stdClass::class)
        ->and(get_object_vars($properties->meta))->toBe([])
        ->and($changes->attributes->options)->toBeInstanceOf(stdClass::class)
        ->and(get_object_vars($changes->attributes->options))->toBe([]);
});

it('refuses a tombstone that matches an URL-encoded identifier form', function (): void {
    config()->set('audit.erasure_tombstone', 'Ada%20Lovelace!');

    expect(fn () => eraseAda('42'))
        ->toThrow(InvalidArgumentException::class, 'The tombstone must not contain an identifier');
});

it('scrubs JSON that PHP cannot decode without wiping the column', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['name' => 'Shop'],
    ]);

    // Leading NUL in a key (\u0000) is valid JSON for the DB; PHP's decoder rejects it.
    DB::table('activity_log')->where('id', $activityId)->update([
        'attribute_changes' => '{"attributes":{"\\u0000note":"Ada Lovelace","title":"kept"}}',
    ]);

    eraseAda('42');

    $raw = (string) DB::table('activity_log')->where('id', $activityId)->value('attribute_changes');

    expect(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->not->toBeNull()
        ->and($raw)->not->toContain('Ada Lovelace')
        // MySQL's JSON type may insert spaces after `:`; assert the sibling stays.
        ->and(preg_match('/"title"\s*:\s*"kept"/', $raw))->toBe(1)
        ->and($raw)->not->toBe('{}')
        ->and($raw)->not->toBe('{ }');
});

it('scrubs personal keys in unreadable properties without wiping siblings', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [
        'ip' => '203.0.113.9',
    ], []);

    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"\\u0000meta":"x","name":"Ada Lovelace","user_agent":"Firefox","source":"settings"}',
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Ada Lovelace'],
    );

    $raw = (string) DB::table('activity_log')->where('id', $activityId)->value('properties');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Ada Lovelace'],
    );

    expect($report->changed())->toBe(1)
        ->and($raw)->not->toBe('{}')
        ->and(preg_match('/"source"\s*:\s*"settings"/', $raw))->toBe(1)
        ->and(preg_match('/"name"\s*:\s*"erased"/', $raw))->toBe(1)
        ->and(preg_match('/"user_agent"\s*:\s*"erased"/', $raw))->toBe(1)
        ->and($raw)->not->toContain('Ada Lovelace')
        ->and($raw)->not->toContain('Firefox')
        ->and($second->changed())->toBe(0);
});

it('keeps structural keys that equal a username identifier', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['name' => 'Shop', 'assigned_to' => 'old'],
        'old' => ['name' => 'Store', 'assigned_to' => 'prior'],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['old', 'name'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['name' => 'Shop', 'assigned_to' => 'erased'],
        'old' => ['name' => 'Store', 'assigned_to' => 'prior'],
    ]);
});

it('scrubs complete mailbox tokens including encoded forms and trailing punctuation', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => [
            'note' => 'Contact ada@example.test. Also billing+ada@example.test and billing.ada%40example.test',
            'encoded' => 'see %61da%40example.test and \\u0061da@example.test',
            'unicode_at' => 'billing.ada\\u0040example.test',
        ],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => [
            'note' => 'Contact erased. Also billing+ada@example.test and billing.ada@example.test',
            // Decode-first: %40 / \u0061 become the mailbox, then match; \u0040 in a longer local-part decodes but does not match.
            'encoded' => 'see erased and erased',
            'unicode_at' => 'billing.ada@example.test',
        ],
    ]);
});

it('does not match an accented prefix of the person\'s mailbox', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['note' => 'Write éada@example.test and ada@example.test'],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['note' => 'Write éada@example.test and erased'],
    ]);
});

it('does not let a username identifier carve into a third-party mailbox', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['note' => 'billing.ada@example.test'],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test', 'ada'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['note' => 'billing.ada@example.test'],
    ]);
});

it('scrubs escaped Unicode name and phone forms after decoding', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => [
            'note' => 'Signed J\\u00f6rg, call 39\\u0033331234567',
        ],
    ]);

    app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Jörg', '393331234567'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'attributes' => ['note' => 'Signed erased, call erased'],
    ]);
});

it('does not roll back earlier rows when a surrogate pair appears in free text', function (): void {
    $firstId = seedCausedActivity('project', '7', '42', ['ip' => '203.0.113.9'], [
        'attributes' => ['title' => 'first'],
    ]);
    $secondId = seedCausedActivity('project', '8', '42', [], [
        'attributes' => ['note' => '\\uD83D\\uDE00ada@example.test'],
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect($report->changed())->toBe(2)
        ->and(erasedActivityJson($firstId, 'properties'))->toEqual(['ip' => 'erased'])
        ->and(DB::table('activity_log')->where('id', $firstId)->value('anonymised_at'))->not->toBeNull()
        // Exact form: paired surrogates decode to U+1F600, then the mailbox is scrubbed.
        ->and(erasedActivityJson($secondId, 'attribute_changes')['attributes']['note'])->toBe("\u{1F600}erased")
        ->and(DB::table('activity_log')->where('id', $secondId)->value('anonymised_at'))->not->toBeNull();
});

it('tombstones a value with a lone surrogate instead of throwing', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['note' => 'broken \\uD83D alone'],
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['ada@example.test'],
    );

    expect($report->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ]);
});

it('scrubs personal keys when the subject morph has a type but no id', function (): void {
    $activityId = (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'description' => 'Legacy row',
        'subject_type' => 'project',
        'subject_id' => null,
        'causer_type' => 'user',
        'causer_id' => '42',
        'attribute_changes' => json_encode([
            'old' => ['email' => 'shop@example.test', 'name' => 'Shop'],
        ], JSON_THROW_ON_ERROR),
        'created_at' => '2026-11-25 12:00:00',
    ]);

    eraseAda('42');

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'old' => ['email' => 'erased', 'name' => 'erased'],
    ]);
});

it('does not rewrite after generic patterns settle on the first run', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], []);

    DB::table('activity_log')->where('id', $activityId)->update([
        'description' => 'Contact pre/bob@example.test',
    ]);

    $first = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['pre/erased'],
    );
    $description = DB::table('activity_log')->where('id', $activityId)->value('description');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['pre/erased'],
    );

    expect($first->changed())->toBe(1)
        // Email pattern yields pre/erased; that still matches the identifier → fail closed.
        ->and($description)->toBe('erased')
        ->and($second->changed())->toBe(0)
        ->and(DB::table('activity_log')->where('id', $activityId)->value('description'))->toBe($description);
});

it('fail-closes glued generic mailboxes so a second run is idle', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], []);

    DB::table('activity_log')->where('id', $activityId)->update([
        'description' => 'Contact bob@example.test@example.net',
    ]);

    $first = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: [],
    );
    $description = DB::table('activity_log')->where('id', $activityId)->value('description');

    $second = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: [],
    );

    expect($first->changed())->toBe(1)
        ->and($description)->toBe('erased')
        ->and($second->changed())->toBe(0)
        ->and(DB::table('activity_log')->where('id', $activityId)->value('description'))->toBe($description);
});

it('tombstones a low-surrogate escape instead of hanging on a zero-width token', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['note' => 'Historical \\uDE00 value'],
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['\\uDE00'],
    );

    expect($report->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ])
        ->and((string) DB::table('activity_log')->where('id', $activityId)->value('attribute_changes'))
        ->not->toContain('Historical');
});

it('scrubs a credential-only row when properties also hold a NUL-prefixed key', function (): void {
    $keyPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '1', [
        'api_key_id' => $keyPublicId,
        'ip' => '203.0.113.9',
    ], [
        'attributes' => ['note' => 'Ada'],
    ]);

    // Sibling key with \u0000: valid stored JSON; PHP cannot decode the object,
    // and PostgreSQL rejects JSON path operators over it.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"api_key_id":"'.$keyPublicId.'","\\u0000meta":"x","ip":"203.0.113.9"}',
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        publicIds: [$keyPublicId],
        identifiers: ['Ada'],
    );

    $rawProperties = (string) DB::table('activity_log')->where('id', $activityId)->value('properties');

    expect($report->changed())->toBe(1)
        ->and(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->not->toBeNull()
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ])
        ->and(preg_match('/"api_key_id"\s*:\s*"erased"/', $rawProperties))->toBe(1)
        ->and(preg_match('/"ip"\s*:\s*"erased"/', $rawProperties))->toBe(1)
        ->and($rawProperties)->not->toBe('{}');
});

it('scrubs an exact international mailbox after NFC', function (): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'old' => ['email' => 'é.ada@example.test'],
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '42',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        identifiers: ['é.ada@example.test'],
    );

    expect(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
        'old' => ['email' => 'erased'],
    ])
        // Causer morph kept-count must stay exact (ternary on hasSubjectRef).
        ->and($report->stores['cleartext:activity_log.causer_id']['kept'] ?? null)->toBe(1)
        ->and($report->stores['cleartext:activity_log.subject_id']['kept'] ?? null)->toBe(0);
});

it('does not claim ownership from a nested api_key_id', function (): void {
    $keyPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '1', [
        'name' => 'Shop',
        'email' => 'shop@example.test',
        'context' => ['api_key_id' => $keyPublicId],
    ], [
        'attributes' => ['title' => 'kept'],
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        publicIds: [$keyPublicId],
        identifiers: ['Shop'],
    );

    expect($report->changed())->toBe(0)
        ->and(erasedActivityJson($activityId, 'properties'))->toEqual([
            'name' => 'Shop',
            'email' => 'shop@example.test',
            'context' => ['api_key_id' => $keyPublicId],
        ])
        ->and(DB::table('activity_log')->where('id', $activityId)->value('anonymised_at'))->toBeNull();
});

it('matches a top-level credential with an uppercase UUID and a unicode-escaped key', function (): void {
    $keyPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '1', [], [
        'attributes' => ['note' => 'Ada'],
    ]);

    // Uppercase UUID (case-sensitive LIKE on server engines) and \u005f in the key.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"api\\u005fkey_id":"'.strtoupper($keyPublicId).'","ip":"203.0.113.9"}',
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        publicIds: [$keyPublicId],
        identifiers: ['Ada'],
    );

    $rawProperties = (string) DB::table('activity_log')->where('id', $activityId)->value('properties');

    expect($report->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ])
        ->and($rawProperties)->not->toContain(strtoupper($keyPublicId))
        ->and($rawProperties)->not->toContain($keyPublicId)
        ->and(preg_match('/"ip"\s*:\s*"erased"/', $rawProperties))->toBe(1);
});

it('matches a top-level credential when a letter in the key is JSON-escaped', function (): void {
    $keyPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '1', [], [
        'attributes' => ['note' => 'Ada'],
    ]);

    // `\u0069` is `i`: key-name LIKE fragments miss this; the UUID value must select the row.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"api_key_\\u0069d":"'.$keyPublicId.'","ip":"203.0.113.9"}',
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: (string) Str::uuid(),
        mode: AuditEraser::ANONYMISE,
        publicIds: [$keyPublicId],
        identifiers: ['Ada'],
    );

    expect($report->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ])
        ->and((string) DB::table('activity_log')->where('id', $activityId)->value('properties'))
        ->not->toContain($keyPublicId);
});

it('matches a top-level creator link when a letter in the key is JSON-escaped', function (): void {
    $creatorPublicId = (string) Str::uuid();
    $activityId = seedCausedActivity('project', '7', '1', [], [
        'attributes' => ['note' => 'Ada'],
    ]);

    // `\u0063` is `c` in `created_by`.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"api_key_\\u0063reated_by":"'.$creatorPublicId.'","email":"someone-else@example.test"}',
    ]);

    $report = app(AuditEraser::class)->erase(
        userId: '99',
        userPublicId: $creatorPublicId,
        mode: AuditEraser::ANONYMISE,
        identifiers: ['Ada'],
    );

    expect($report->changed())->toBe(1)
        ->and(erasedActivityJson($activityId, 'attribute_changes'))->toEqual([
            'attributes' => ['note' => 'erased'],
        ])
        ->and((string) DB::table('activity_log')->where('id', $activityId)->value('description'))
        ->toBe('Project updated')
        ->and((string) DB::table('activity_log')->where('id', $activityId)->value('properties'))
        ->toContain('someone-else@example.test');
});

it('scrubs unreadable properties that hold a long string', function (string $filler): void {
    $activityId = seedCausedActivity('user', '42', '42', ['ip' => '203.0.113.9'], []);
    $note = str_repeat($filler, intdiv(60_000, strlen($filler)));

    // The pattern that reads one stored string used to fail on a value of about
    // 10 kB, and the column then kept every string as it was.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"\\u0000meta":"x","note":"'.$note.' ada@example.test wrote","contact":"ada@example.test","source":"settings"}',
    ]);

    eraseAda('42');

    $raw = (string) DB::table('activity_log')->where('id', $activityId)->value('properties');

    expect($raw)->not->toContain('ada@example.test')
        ->and($raw)->toContain($note)
        // MySQL's JSON type prints a space after the colon.
        ->and($raw)->toMatch('/"source":\s*"settings"/');
})->with([
    'plain text' => ['word '],
    'escaped characters' => ['\\n\\"'],
]);

it('reads a long list element of unreadable properties once', function (): void {
    $activityId = seedCausedActivity('user', '42', '42', ['ip' => '203.0.113.9'], []);

    // A string that no colon follows is not a key. Without (*SKIP) the pattern
    // for keys started again at every escaped quote inside it: 80 kB took a second.
    DB::table('activity_log')->where('id', $activityId)->update([
        'properties' => '{"\\u0000meta":"x","tags":["'.str_repeat('\\"', 100_000).'"],"contact":"ada@example.test"}',
    ]);

    $startedAt = hrtime(true);

    eraseAda('42');

    expect((hrtime(true) - $startedAt) / 1_000_000_000)->toBeLessThan(1.0)
        ->and((string) DB::table('activity_log')->where('id', $activityId)->value('properties'))->not->toContain('ada@example.test');
});

it('erases the address of the person that follows another address', function (string $separator): void {
    $activityId = seedCausedActivity('project', '7', '42', [], [
        'attributes' => ['contacts' => 'other@example.org'.$separator.'ada@example.test'],
    ]);

    eraseAda('42');

    // The second address starts inside the run that ends the first one.
    expect(erasedActivityJson($activityId, 'attribute_changes'))
        ->toEqual(['attributes' => ['contacts' => 'other@example.org'.$separator.'erased']]);
})->with(['hyphen' => ['-'], 'underscore' => ['_'], 'plus' => ['+']]);
