<?php

declare(strict_types=1);

use Illuminate\Config\Repository;
use Qiick\Audit\Enums\ActivityHashFormatEnum;
use Qiick\Audit\Services\ActivityHashService;

/*
 * The hash format tag (issue #34, decision 2026-12-01): every stored hash
 * names its algorithm and version, rows of every known format verify side by
 * side, and anything this release cannot recompute fails closed.
 */

const CANONICAL_PAYLOAD = '{"event":"created","public_id":"0193a3b0-7c1d-7000-8000-000000000001"}';

it('tags a SHA-256 hash as sha256:v1 with lowercase hex that fits string(255)', function (): void {
    $storedHash = ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD);

    expect($storedHash)->toBe('sha256:v1:'.hash('sha256', CANONICAL_PAYLOAD))
        ->and(strlen($storedHash))->toBe(74)
        ->and(strlen($storedHash))->toBeLessThanOrEqual(255);
});

it('verifies a stored hash in the format its tag names', function (): void {
    expect(ActivityHashService::fromConfig(new Repository(['audit' => ['chain' => ['keyed' => false]]]))->verifies(ActivityHashFormatEnum::Sha256V1->hash(CANONICAL_PAYLOAD), CANONICAL_PAYLOAD))->toBeTrue();
});

it('fails closed on a changed payload, an unknown tag, an untagged or malformed digest', function (string $storedHash): void {
    expect(ActivityHashService::fromConfig(new Repository(['audit' => ['chain' => ['keyed' => false]]]))->verifies($storedHash, CANONICAL_PAYLOAD))->toBeFalse();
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

it('separates the application key from a dedicated audit key', function (): void {
    $configuredKey = str_repeat('a', 32);
    $config = new Repository(['app' => ['key' => 'base64:'.base64_encode($configuredKey)]]);
    $derived = hash_hkdf('sha256', $configuredKey, 32, 'qiick/laravel-audit/chain/v1');
    $expected = 'hmac-sha256:v1:'.hash('sha256', $derived).':'.hash_hmac('sha256', CANONICAL_PAYLOAD, $derived);
    $applicationHashes = ActivityHashService::fromConfig($config);
    expect($applicationHashes->hash(CANONICAL_PAYLOAD))->toBe($expected)
        ->and($applicationHashes->verifies($expected, CANONICAL_PAYLOAD))->toBeTrue()
        ->and($applicationHashes->verifies($expected, CANONICAL_PAYLOAD.' '))->toBeFalse()
        ->and($applicationHashes->verifies('untagged', CANONICAL_PAYLOAD))->toBeFalse();

    $config->set('audit.chain.key', 'base64:'.base64_encode($configuredKey));
    $dedicatedHashes = ActivityHashService::fromConfig($config);
    $dedicatedTag = 'hmac-sha256:v1:'.hash('sha256', $configuredKey).':';
    expect($dedicatedHashes->hash(CANONICAL_PAYLOAD))->toBe($dedicatedTag.hash_hmac('sha256', CANONICAL_PAYLOAD, $configuredKey))
        ->and($dedicatedHashes->verifies($expected, CANONICAL_PAYLOAD))->toBeFalse()
        ->and($dedicatedHashes->storedHashPatterns())->toBe([$dedicatedTag.str_repeat('_', 64)]);
});

it('keeps dedicated previous keys verification-only', function (): void {
    $oldKey = str_repeat('a', 32);
    $newKey = str_repeat('b', 32);
    $config = new Repository(['audit' => ['chain' => ['key' => $oldKey]]]);
    $oldHash = ActivityHashService::fromConfig($config)->hash(CANONICAL_PAYLOAD);
    $config->set('audit.chain.key', $newKey);
    $config->set('audit.chain.previous_keys', [$oldKey]);
    $rotated = ActivityHashService::fromConfig($config);
    $oldTag = 'hmac-sha256:v1:'.hash('sha256', $oldKey).':';
    $newTag = 'hmac-sha256:v1:'.hash('sha256', $newKey).':';

    expect($rotated->hash(CANONICAL_PAYLOAD))->toBe($newTag.hash_hmac('sha256', CANONICAL_PAYLOAD, $newKey))
        ->and($rotated->verifies($oldHash, CANONICAL_PAYLOAD))->toBeTrue()
        ->and($rotated->storedHashPatterns())->toBe([$newTag.str_repeat('_', 64), $oldTag.str_repeat('_', 64)]);
});

it('signs with the current key only and verifies a retired key up to its valid-until date', function (): void {
    $oldKey = str_repeat('a', 32);
    $newKey = str_repeat('b', 32);
    $config = new Repository(['audit' => ['chain' => ['key' => $oldKey]]]);
    $oldHash = ActivityHashService::fromConfig($config)->hash(CANONICAL_PAYLOAD);
    $config->set('audit.chain.key', $newKey);
    $config->set('audit.chain.previous_keys', [['key' => 'base64:'.base64_encode($oldKey), 'valid_until' => '2026-12-31T12:00:00+01:00']]);
    $rotated = ActivityHashService::fromConfig($config);
    $newHash = $rotated->hash(CANONICAL_PAYLOAD);

    expect($newHash)->toBe('hmac-sha256:v1:'.hash('sha256', $newKey).':'.hash_hmac('sha256', CANONICAL_PAYLOAD, $newKey))
        ->and($rotated->verifies($oldHash, CANONICAL_PAYLOAD, new DateTimeImmutable('2026-12-31T11:00:00Z')))->toBeTrue()
        ->and($rotated->verifies($oldHash, CANONICAL_PAYLOAD, new DateTimeImmutable('2026-12-31T11:00:01Z')))->toBeFalse()
        ->and($rotated->verifies($oldHash, CANONICAL_PAYLOAD))->toBeFalse()
        ->and($rotated->verifies($newHash, CANONICAL_PAYLOAD))->toBeTrue()
        ->and($rotated->verifies($newHash, CANONICAL_PAYLOAD, new DateTimeImmutable('2030-01-01T00:00:00Z')))->toBeTrue();
});

it('keeps the earliest retirement of a previous key listed twice', function (): void {
    $oldKey = str_repeat('a', 32);
    $config = new Repository(['audit' => ['chain' => ['key' => $oldKey]]]);
    $oldHash = ActivityHashService::fromConfig($config)->hash(CANONICAL_PAYLOAD);
    $config->set('audit.chain.key', str_repeat('b', 32));
    $config->set('audit.chain.previous_keys', [
        ['key' => $oldKey, 'valid_until' => '2026-12-31T00:00:00Z'],
        ['key' => $oldKey, 'valid_until' => '2027-12-31T00:00:00Z'],
        $oldKey,
    ]);
    $rotated = ActivityHashService::fromConfig($config);

    expect($rotated->verifies($oldHash, CANONICAL_PAYLOAD, new DateTimeImmutable('2026-12-31T00:00:00Z')))->toBeTrue()
        ->and($rotated->verifies($oldHash, CANONICAL_PAYLOAD, new DateTimeImmutable('2027-01-01T00:00:00Z')))->toBeFalse();
});

it('never retires the current key through a previous entry', function (): void {
    $key = str_repeat('a', 32);
    $hashes = ActivityHashService::fromConfig(new Repository(['audit' => ['chain' => [
        'key' => $key,
        'previous_keys' => [str_repeat('o', 32), ['key' => $key, 'valid_until' => '2000-01-01T00:00:00Z']],
    ]]]));

    expect($hashes->verifies($hashes->hash(CANONICAL_PAYLOAD), CANONICAL_PAYLOAD, new DateTimeImmutable('2030-01-01T00:00:00Z')))->toBeTrue();
});

it('rejects a malformed retired key entry', function (mixed $entry, string $message): void {
    $config = new Repository(['audit' => ['chain' => ['key' => str_repeat('b', 32), 'previous_keys' => [$entry]]]]);

    expect(fn () => ActivityHashService::fromConfig($config))->toThrow(InvalidArgumentException::class, $message)
        ->and(fn () => ActivityHashService::assertBootConfiguration($config))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'date without offset' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-12-31T00:00:00'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'date only' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-12-31'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'impossible day' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-02-31T12:00:00Z'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'month 13' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-13-01T12:00:00Z'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'numeric date' => [['key' => str_repeat('a', 32), 'valid_until' => 20261231], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'hour 25' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-12-01T25:00:00Z'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'missing date' => [['key' => str_repeat('a', 32)], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'unknown field' => [['key' => str_repeat('a', 32), 'valid_until' => '2026-12-31T00:00:00Z', 'note' => 'x'], 'audit.chain.previous_keys entries must be a key or a key with an ISO 8601 valid_until date.'],
    'short key' => [['key' => 'short', 'valid_until' => '2026-12-31T00:00:00Z'], 'audit.chain.previous_keys must supply 32 key bytes.'],
]);

it('accepts a Laravel AES-128 key for HKDF', function (): void {
    $configuredKey = str_repeat('a', 16);
    $derived = hash_hkdf('sha256', $configuredKey, 32, 'qiick/laravel-audit/chain/v1');
    $hashes = ActivityHashService::fromConfig(new Repository(['app' => ['key' => $configuredKey]]));

    expect($hashes->hash(CANONICAL_PAYLOAD))->toBe('hmac-sha256:v1:'.hash('sha256', $derived).':'.hash_hmac('sha256', CANONICAL_PAYLOAD, $derived));
});

it('takes a retirement date only for previous dedicated keys', function (string $path, mixed $value, string $message): void {
    $config = new Repository(['app' => ['key' => str_repeat('a', 32)], 'audit' => ['chain' => ['key' => str_repeat('b', 32)]]]);
    $config->set($path, $value);

    expect(fn () => ActivityHashService::fromConfig($config))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'current dedicated key' => ['audit.chain.key', ['key' => str_repeat('c', 32), 'valid_until' => '2026-12-31T00:00:00Z'], 'audit.chain.key must supply 32 key bytes.'],
]);

it('takes no retirement date for previous application keys', function (): void {
    $config = new Repository(['app' => ['key' => str_repeat('a', 32), 'previous_keys' => [['key' => str_repeat('c', 32), 'valid_until' => '2026-12-31T00:00:00Z']]]]);

    expect(fn () => ActivityHashService::fromConfig($config))->toThrow(InvalidArgumentException::class, 'app.previous_keys must supply 16 or 32 key bytes.');
});

it('rejects invalid key configuration without echoing key material', function (string $path, mixed $value, string $message): void {
    $config = new Repository(['app' => ['key' => str_repeat('a', 32)]]);
    $config->set($path, $value);

    expect(fn () => ActivityHashService::fromConfig($config))->toThrow(InvalidArgumentException::class, $message);
})->with([
    ['audit.chain.keyed', 'false', 'audit.chain.keyed must be true or false.'],
    ['app.key', null, 'app.key must supply 16 or 32 key bytes.'],
    ['app.key', 'base64:invalid!', 'app.key must supply 16 or 32 key bytes.'],
    ['app.key', 'short', 'app.key must supply 16 or 32 key bytes.'],
    ['app.previous_keys', 'wrong type', 'app.previous_keys must be a list of keys.'],
    ['app.previous_keys', ['key' => 'wrong type'], 'app.previous_keys must be a list of keys.'],
    ['app.previous_keys', ['invalid'], 'app.previous_keys must supply 16 or 32 key bytes.'],
    ['audit.chain.key', 'base64:invalid!', 'audit.chain.key must supply 32 key bytes.'],
    ['audit.chain.key', 'base64:'.base64_encode(str_repeat('a', 32)).'!', 'audit.chain.key must supply 32 key bytes.'],
    ['audit.chain.key', 'sixteen-byte-key', 'audit.chain.key must supply 32 key bytes.'],
]);

it('refuses to create a keyed digest without its complete signing context', function (?string $key, ?string $keyId): void {
    expect(fn () => ActivityHashFormatEnum::HmacSha256V1->hash(CANONICAL_PAYLOAD, $key, $keyId))
        ->toThrow(LogicException::class, 'A keyed audit hash requires a key and key id.');
})->with([[null, 'test-id'], ['test-key', null]]);

it('accepts only unkeyed hashes and ignores absent credentials in explicit unkeyed mode', function (): void {
    $config = new Repository(['audit' => ['chain' => ['keyed' => false]]]);
    $hashes = ActivityHashService::fromConfig($config);

    expect($hashes->hash(CANONICAL_PAYLOAD))->toBe('sha256:v1:'.hash('sha256', CANONICAL_PAYLOAD))
        ->and($hashes->storedHashPatterns())->toBe(['sha256:v1:'.str_repeat('_', 64)]);
});

it('hashes a payload in parts like the whole payload', function (?string $key, ActivityHashFormatEnum $format): void {
    $parts = (function (): Generator {
        yield from str_split(CANONICAL_PAYLOAD, 7);
    })();

    expect($format->hash($parts, $key, $key))->toBe($format->hash(CANONICAL_PAYLOAD, $key, $key));
})->with([[null, ActivityHashFormatEnum::Sha256V1], ['test-key', ActivityHashFormatEnum::HmacSha256V1]]);

it('does not copy a large part to hash it', function (): void {
    $part = str_repeat('x', 8 * 1024 * 1024);
    memory_reset_peak_usage();
    $memoryBefore = memory_get_usage();
    ActivityHashFormatEnum::Sha256V1->hash([$part, $part]);

    expect(memory_get_peak_usage() - $memoryBefore)->toBeLessThan(1024 * 1024);
});
