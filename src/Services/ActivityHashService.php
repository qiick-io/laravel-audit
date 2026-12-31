<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use DateTimeImmutable;
use DateTimeInterface;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use Qiick\Audit\Enums\ActivityHashFormatEnum;
use SensitiveParameter;

/**
 * Resolves the audit key ring for a single operation. Only the current key
 * signs, and previous keys validate old evidence after a rotation. A retired
 * dedicated key can carry a `valid_until` date: it then verifies only entries
 * whose signed date is not after it.
 *
 * @internal
 */
final readonly class ActivityHashService
{
    private const string APP_KEY_CONTEXT = 'qiick/laravel-audit/chain/v1';

    private const int KEY_BYTES = 32;

    /** ISO 8601 with an explicit offset, so no host time zone changes the retirement. */
    private const string VALID_UNTIL_FORMAT = '!Y-m-d\\TH:i:sP';

    /**
     * @param  array<string, string>  $keysById  Current key first, followed by verification-only keys.
     * @param  array<string, DateTimeImmutable>  $validUntilById  Retirement dates of previous keys.
     */
    private function __construct(#[SensitiveParameter] private array $keysById, private array $validUntilById = []) {}

    /** @throws InvalidArgumentException when the selected signing configuration is unusable */
    public static function fromConfig(ConfigRepository $config): self
    {
        if (! self::isKeyed($config)) {
            return new self([]);
        }

        $validUntilById = [];
        $keysById = self::configuredKeys($config, usesAppKey: $config->get('audit.chain.key') === null, shouldAllowMissingCurrentKey: false, validUntilById: $validUntilById);

        return new self($keysById, $validUntilById);
    }

    /** Laravel must boot before its key:generate command can provision APP_KEY. */
    public static function assertBootConfiguration(ConfigRepository $config): void
    {
        $isKeyed = self::isKeyed($config);
        self::configuredKeys($config, usesAppKey: false, shouldAllowMissingCurrentKey: true);

        if ($isKeyed && $config->get('audit.chain.key') === null) {
            self::configuredKeys($config, usesAppKey: true, shouldAllowMissingCurrentKey: true);
        }
    }

    private static function isKeyed(ConfigRepository $config): bool
    {
        $isKeyed = $config->get('audit.chain.keyed', true);

        if (! is_bool($isKeyed)) {
            throw new InvalidArgumentException('audit.chain.keyed must be true or false.');
        }

        return $isKeyed;
    }

    /**
     * @param  array<string, DateTimeImmutable>  $validUntilById
     * @return array<string, string>
     */
    private static function configuredKeys(ConfigRepository $config, bool $usesAppKey, bool $shouldAllowMissingCurrentKey, array &$validUntilById = []): array
    {
        $currentPath = $usesAppKey ? 'app.key' : 'audit.chain.key';
        $previousPath = $usesAppKey ? 'app.previous_keys' : 'audit.chain.previous_keys';
        $current = $config->get($currentPath);
        $previous = $config->get($previousPath, []);

        if (! is_array($previous) || ! array_is_list($previous)) {
            throw new InvalidArgumentException("{$previousPath} must be a list of keys.");
        }

        $keysById = [];

        foreach ([$current, ...$previous] as $position => $configuredKey) {
            if ($position === 0 && $shouldAllowMissingCurrentKey && ($configuredKey === null || ($usesAppKey && $configuredKey === ''))) {
                continue;
            }

            $path = $position === 0 ? $currentPath : $previousPath;
            $validUntil = null;

            // Laravel reads app.previous_keys itself, so only dedicated previous keys take a retirement date.
            if ($position > 0 && ! $usesAppKey && is_array($configuredKey)) {
                [$configuredKey, $validUntil] = self::retiredKey($configuredKey, $path);
            }

            $key = self::keyBytes($configuredKey, $path, $usesAppKey);
            $keyId = hash('sha256', $key);

            // A key listed twice keeps its earliest retirement.
            if ($validUntil !== null && $keyId !== array_key_first($keysById)) {
                $validUntilById[$keyId] = min($validUntilById[$keyId] ?? $validUntil, $validUntil);
            }

            $keysById[$keyId] = $key;
        }

        return $keysById;
    }

    /**
     * @param  array<array-key, mixed>  $configuredKey
     * @return array{mixed, DateTimeImmutable}
     */
    private static function retiredKey(#[SensitiveParameter] array $configuredKey, string $path): array
    {
        $message = "{$path} entries must be a key or a key with an ISO 8601 valid_until date.";
        $validUntil = $configuredKey['valid_until'] ?? null;

        if (array_keys($configuredKey) !== ['key', 'valid_until'] || ! is_string($validUntil)) {
            throw new InvalidArgumentException($message);
        }

        $parsed = DateTimeImmutable::createFromFormat(self::VALID_UNTIL_FORMAT, $validUntil);

        // PHP rolls 2026-02-31 or hour 25 over into a later date, so the date and time must read back unchanged.
        if ($parsed === false || $parsed->format('Y-m-d\\TH:i:s') !== substr($validUntil, 0, 19)) {
            throw new InvalidArgumentException($message);
        }

        return [$configuredKey['key'], $parsed];
    }

    /** A dedicated key isolates the chain from changes to Laravel's encryption keys. */
    private static function keyBytes(#[SensitiveParameter] mixed $configuredKey, string $path, bool $usesAppKey): string
    {
        $expectedLength = $usesAppKey ? '16 or 32' : '32';

        if (! is_string($configuredKey)) {
            throw new InvalidArgumentException("{$path} must supply {$expectedLength} key bytes.");
        }

        $key = str_starts_with($configuredKey, 'base64:') ? base64_decode(substr($configuredKey, 7), strict: true) : $configuredKey;

        if ($key === false || (strlen($key) !== self::KEY_BYTES && ! ($usesAppKey && strlen($key) === 16))) {
            throw new InvalidArgumentException("{$path} must supply {$expectedLength} key bytes.");
        }

        return $usesAppKey ? hash_hkdf('sha256', $key, self::KEY_BYTES, self::APP_KEY_CONTEXT) : $key;
    }

    /** @param string|iterable<string> $canonicalPayload */
    public function hash(string|iterable $canonicalPayload): string
    {
        $currentKeyId = array_key_first($this->keysById);

        if ($currentKeyId === null) {
            return ActivityHashFormatEnum::Sha256V1->hash($canonicalPayload);
        }

        return ActivityHashFormatEnum::HmacSha256V1->hash($canonicalPayload, $this->keysById[$currentKeyId], $currentKeyId);
    }

    /**
     * @param  string|iterable<string>  $canonicalPayload
     * @param  ?DateTimeInterface  $signedAt  The date the payload signs; a retired key fails closed without it.
     */
    public function verifies(string $storedHash, string|iterable $canonicalPayload, ?DateTimeInterface $signedAt = null): bool
    {
        if ($this->keysById === []) {
            return hash_equals(ActivityHashFormatEnum::Sha256V1->hash($canonicalPayload), $storedHash);
        }

        $parts = explode(':', $storedHash);

        if (count($parts) !== 4) {
            return false;
        }

        [, , $keyId] = $parts;
        $key = $this->keysById[$keyId] ?? null;
        $validUntil = $this->validUntilById[$keyId] ?? null;

        if ($validUntil !== null && ($signedAt === null || $signedAt > $validUntil)) {
            return false;
        }

        return $key !== null && hash_equals(ActivityHashFormatEnum::HmacSha256V1->hash($canonicalPayload, $key, $keyId), $storedHash);
    }

    /** @return non-empty-list<string> SQL LIKE patterns for the tags this key ring can verify */
    public function storedHashPatterns(): array
    {
        // Both formats use SHA-256 and store one lowercase hex character per wildcard.
        $digest = str_repeat('_', strlen(hash('sha256', ActivityHashFormatEnum::Sha256V1->value)));

        if ($this->keysById === []) {
            return [ActivityHashFormatEnum::Sha256V1->value.':'.$digest];
        }

        return array_map(
            fn (string $keyId): string => ActivityHashFormatEnum::HmacSha256V1->value.':'.$keyId.':'.$digest,
            array_keys($this->keysById),
        );
    }
}
