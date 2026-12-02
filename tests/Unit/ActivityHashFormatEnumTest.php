<?php

declare(strict_types=1);

use Qiick\Audit\Enums\ActivityHashFormatEnum;

/*
 * The hash format tag (issue #34, decision 2026-12-01): every stored hash
 * names its algorithm and version, rows of every known format verify side by
 * side, and anything this release cannot recompute fails closed.
 */

const CANONICAL_PAYLOAD = '{"event":"created","public_id":"0193a3b0-7c1d-7000-8000-000000000001"}';

it('tags a SHA-256 hash as sha256:v1 with lowercase hex that fits string(160)', function (): void {
    $storedHash = ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD);

    expect($storedHash)->toBe('sha256:v1:'.hash('sha256', CANONICAL_PAYLOAD))
        ->and(strlen($storedHash))->toBe(74)
        ->and(strlen($storedHash))->toBeLessThanOrEqual(160);
});

it('verifies a stored hash in the format its tag names', function (): void {
    expect(ActivityHashFormatEnum::verify(ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD), CANONICAL_PAYLOAD))->toBeTrue();
});

it('fails closed on a changed payload, an unknown tag, an untagged or malformed digest', function (string $storedHash): void {
    expect(ActivityHashFormatEnum::verify($storedHash, CANONICAL_PAYLOAD))->toBeFalse();
})->with([
    'changed payload' => fn (): string => ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD.' '),
    'unknown version' => fn (): string => 'sha256:v2:'.hash('sha256', CANONICAL_PAYLOAD),
    'unknown algorithm' => fn (): string => 'sha512:v1:'.hash('sha256', CANONICAL_PAYLOAD),
    'untagged hex' => fn (): string => hash('sha256', CANONICAL_PAYLOAD),
    'tag without version' => fn (): string => 'sha256:'.hash('sha256', CANONICAL_PAYLOAD),
    'uppercase hex' => fn (): string => 'sha256:v1:'.strtoupper(hash('sha256', CANONICAL_PAYLOAD)),
    'trailing text' => fn (): string => ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD).':x',
    'empty' => fn (): string => '',
]);
