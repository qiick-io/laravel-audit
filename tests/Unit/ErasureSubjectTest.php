<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\Models\IntegerKeyedRecord;

/*
 * The erasure contract's value objects. MorphReferenceData compares
 * through getMorphClass(), never the class name (A7).
 */

afterEach(function (): void {
    Relation::morphMap([], false);
    Relation::requireMorphMap(false);
});

it('builds a ref from a model with its morph class and string key', function (): void {
    $record = (new IntegerKeyedRecord)->forceFill(['id' => 42]);

    $ref = MorphReferenceData::of($record);

    expect($ref->type)->toBe(IntegerKeyedRecord::class)
        ->and($ref->id)->toBe('42');
});

it('uses the morph map alias, not the class name (A7)', function (): void {
    Relation::morphMap(['user' => AuthenticatableRecord::class]);

    expect(MorphReferenceData::of((new AuthenticatableRecord)->forceFill(['id' => 7]))->type)->toBe('user');
});

it('refuses a model without a key', function (): void {
    expect(fn () => MorphReferenceData::of(new IntegerKeyedRecord))
        ->toThrow(InvalidArgumentException::class, 'A morph ref needs a model with an integer or string key.');
});

it('refuses an empty type or an id that does not fit the morph columns', function (string $type, string $id, string $message): void {
    expect(fn () => new MorphReferenceData($type, $id))->toThrow(InvalidArgumentException::class, $message);
})->with([
    ['', '1', 'A morph ref needs a type.'],
    ['user', '', 'A morph ref id must have 1 to 64 characters.'],
    ['user', str_repeat('a', 65), 'A morph ref id must have 1 to 64 characters.'],
]);

it('accepts a 64-character id', function (): void {
    expect((new MorphReferenceData('user', str_repeat('a', 64)))->id)->toHaveLength(64);
});

it('carries refs, verified contacts and public UUIDs for the anonymiser', function (): void {
    $ref = new MorphReferenceData('user', '1');
    $publicId = '801254e4-d031-45fd-b7ad-f53caf353fc2';
    $subject = new ErasureSubjectData([$ref], 'erased-user', [
        'ada@example.com', 'é.ada@bücher.example', '2001:db8::7', '192.0.2.7',
        'Ada Lovelace', 'ada', '1234567890', 'ada@', 'ada@invalid domain.example', 'ada@@example.com',
        '192.0.2.999', '192.0.2.7/24', 'a', '801254e4-d031-45fd-b7ad-f53caf353fc3',
    ], [$publicId]);

    expect($subject->refs)->toBe([$ref])
        ->and($subject->tombstone)->toBe('erased-user')
        ->and($subject->identifiers)->toBe(['ada@example.com', 'é.ada@bücher.example', '2001:db8::7', '192.0.2.7', $publicId]);
});

it('refuses an erasure subject that could not be erased cleanly', function (array $refs, string $tombstone, array $identifiers, string $message): void {
    expect(fn () => new ErasureSubjectData($refs, $tombstone, $identifiers))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'no refs' => [[], 'erased-1', [], 'An erasure subject needs at least one morph ref.'],
    'not a ref' => [['user:1'], 'erased-1', [], 'An erasure subject needs at least one morph ref.'],
    'empty tombstone' => [[new MorphReferenceData('user', '1')], ' ', [], 'The tombstone must not be empty.'],
    'empty identifier' => [[new MorphReferenceData('user', '1')], 'erased-1', [''], 'An identifier must be a non-empty string.'],
    'blank identifier' => [[new MorphReferenceData('user', '1')], 'erased-1', ['  '], 'An identifier must be a non-empty string.'],
    'non-string identifier' => [[new MorphReferenceData('user', '1')], 'erased-1', [42], 'An identifier must be a non-empty string.'],
    'tombstone contains an identifier' => [[new MorphReferenceData('user', '1')], 'erased (192.0.2.7)', ['192.0.2.7'], 'The tombstone must not contain an identifier, or erasure would never settle.'],
    'tombstone contains a URL-encoded form' => [[new MorphReferenceData('user', '1')], 'ada%40example.com!', ['ada@example.com'], 'The tombstone must not contain an identifier, or erasure would never settle.'],
]);

it('checks the mailbox domain of an identifier', function (string $identifier, bool $isKept): void {
    $subject = new ErasureSubjectData([new MorphReferenceData('user', '1')], 'erased', [$identifier]);

    expect($subject->identifiers)->toBe($isKept ? [$identifier] : []);
})->with([
    'one-letter domain' => ['ada@x', true],
    'longest domain label' => ['ada@'.str_repeat('a', 63).'.example', true],
    'domain label over the limit' => ['ada@'.str_repeat('a', 64).'.example', false],
]);

it('refuses a malformed public UUID', function (): void {
    expect(fn () => new ErasureSubjectData([new MorphReferenceData('user', '1')], 'erased', publicIds: ['invalid']))
        ->toThrow(InvalidArgumentException::class, 'A public identifier must be a UUID.');
});

it('adds encoded email and space forms and returns them longest first', function (): void {
    $forms = ErasureSubjectData::identifierForms(['ada@example.test', 'Ada Lovelace', 'ab', 'a']);

    expect($forms)->toContain('ada\\u0040example.test')
        ->and($forms)->toContain('Ada\\u0020Lovelace')
        ->and($forms)->toContain('ada%40example.test')
        ->and($forms[0])->toBe('ada\\u0040example.test')
        ->and(array_values(array_filter(
            $forms,
            fn (string $form): bool => $form === 'Ada Lovelace',
        )))->toHaveCount(1)
        ->and(mb_strlen($forms[0]))->toBeGreaterThanOrEqual(mb_strlen($forms[count($forms) - 1]));
});

it('uses mailbox boundaries for unicode at-sign tokens in either case', function (): void {
    foreach (['ada\\u0040example.test', 'ada\\U0040example.test'] as $token) {
        $pattern = ErasureSubjectData::tokenPattern($token);
        expect(preg_match($pattern, "billing.$token"))->toBe(0)
            ->and(preg_match($pattern, "key=$token"))->toBe(1);
    }
});

it('matches a UUID in a URL path', function (): void {
    $publicId = '801254e4-d031-45fd-b7ad-f53caf353fc2';

    expect(preg_match(ErasureSubjectData::tokenPattern($publicId), "GET /users/$publicId/keys"))->toBe(1);
});

it('does not match an address inside a longer mailbox', function (string $text): void {
    expect(preg_match(ErasureSubjectData::tokenPattern('ada@example.test'), $text))->toBe(0);
})->with(['x@ada@example.test', 'a!key=ada@example.test']);

it('keeps literal search text after failed or invalid UTF-8 decoding', function (): void {
    expect(ErasureSubjectData::decodedOrLiteral(null, 'quoted mailbox'))->toBe('quoted mailbox')
        ->and(ErasureSubjectData::decodedOrLiteral("part\xAB", 'literal mailbox'))->toBe('literal mailbox')
        ->and(ErasureSubjectData::decodedOrLiteral('50%off', '50%25off'))->toBe('50%off');
});

it('keeps UUID fragments and larger IP literals intact', function (string $token, array $partial): void {
    $pattern = ErasureSubjectData::tokenPattern($token);
    expect(preg_match($pattern, "($token)"))->toBe(1);

    foreach ($partial as $value) {
        expect(preg_match($pattern, $value))->toBe(0);
    }
})->with([
    'UUID' => ['801254e4-d031-45fd-b7ad-f53caf353fc2', ['copy-801254e4-d031-45fd-b7ad-f53caf353fc2', '801254e4-d031-45fd-b7ad-f53caf353fc2-copy']],
    'IPv4' => ['192.0.2.1', ['192.0.2.1/24', '::ffff:192.0.2.1']],
    'IPv6' => ['2001:db8::7', ['2001:db8::7/64', '2001:db8::7:8']],
]);

it('allows an identifier that equals the tombstone ignoring case', function (): void {
    $subject = new ErasureSubjectData([new MorphReferenceData('user', '1')], '2001:DB8::7', ['2001:db8::7']);

    expect($subject->tombstone)->toBe('2001:DB8::7')
        ->and($subject->identifiers)->toBe(['2001:db8::7']);
});

it('reports the anonymised row count', function (): void {
    expect((new AnonymisationReportData(3))->rows)->toBe(3);
});

it('keeps the 0.x names usable through the Data value objects', function (): void {
    $morphRef = new MorphReferenceData('user', '1');
    $subject = new ErasureSubjectData([$morphRef], 'erased', ['Ada']);

    expect($morphRef)->toBeInstanceOf(MorphReferenceData::class)
        ->and($subject)->toBeInstanceOf(ErasureSubjectData::class)
        ->and($subject->refs)->toBe([$morphRef]);
});
