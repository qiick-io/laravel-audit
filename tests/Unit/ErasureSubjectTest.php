<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Qiick\Audit\Contracts\AnonymisationReport;
use Qiick\Audit\Contracts\ErasureSubject;
use Qiick\Audit\Contracts\MorphRef;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\Models\IntegerKeyedRecord;

/*
 * The erasure contract's value objects (design §4, §5). MorphReferenceData compares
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

it('carries the refs, the tombstone and the identifiers', function (): void {
    $ref = new MorphReferenceData('user', '1');
    $subject = new ErasureSubjectData([$ref], 'erased-user-0193a3b0', ['ada@example.com', 'Ada Lovelace']);

    expect($subject->refs)->toBe([$ref])
        ->and($subject->tombstone)->toBe('erased-user-0193a3b0')
        ->and($subject->identifiers)->toBe(['ada@example.com', 'Ada Lovelace']);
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
    'tombstone contains an identifier' => [[new MorphReferenceData('user', '1')], 'erased-ada', ['ADA'], 'The tombstone must not contain an identifier, or erasure would never settle.'],
    'tombstone contains a URL-encoded form' => [[new MorphReferenceData('user', '1')], 'Ada%20Lovelace!', ['Ada Lovelace'], 'The tombstone must not contain an identifier, or erasure would never settle.'],
]);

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
    expect(ErasureSubjectData::tokenPattern('ada\\u0040example.test'))
        ->toContain('._%+-')
        ->and(ErasureSubjectData::tokenPattern('ada\\U0040example.test'))
        ->toContain('._%+-')
        ->and(ErasureSubjectData::tokenPattern('ada.l'))
        ->not->toContain('._%+-');
});

it('allows an identifier that equals the tombstone ignoring case', function (): void {
    $subject = new ErasureSubjectData([new MorphReferenceData('user', '1')], 'erased', ['ERASED']);

    expect($subject->tombstone)->toBe('erased')
        ->and($subject->identifiers)->toBe(['ERASED']);
});

it('reports the anonymised row count', function (): void {
    expect((new AnonymisationReport(3))->rows)->toBe(3);
});

it('keeps the 0.x names usable through the Data value objects', function (): void {
    $morphRef = new MorphRef('user', '1');
    $subject = new ErasureSubject([$morphRef], 'erased', ['Ada']);

    expect($morphRef)->toBeInstanceOf(MorphReferenceData::class)
        ->and($subject)->toBeInstanceOf(ErasureSubjectData::class)
        ->and($subject->refs)->toBe([$morphRef]);
});
