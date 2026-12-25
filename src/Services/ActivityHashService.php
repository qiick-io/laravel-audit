<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use Qiick\Audit\Enums\ActivityHashFormatEnum;
use SensitiveParameter;

/**
 * Resolves the audit key ring for a single operation. Only the current key
 * signs, and previous keys validate old evidence after a rotation.
 *
 * @internal
 */
final readonly class ActivityHashService
{
    private const string APP_KEY_CONTEXT = 'qiick/laravel-audit/chain/v1';

    private const int KEY_BYTES = 32;

    /** @param array<string, string> $keysById Current key first, followed by verification-only keys. */
    private function __construct(#[SensitiveParameter] private array $keysById) {}

    /** @throws InvalidArgumentException when the selected signing configuration is unusable */
    public static function fromConfig(ConfigRepository $config): self
    {
        if (! self::isKeyed($config)) {
            return new self([]);
        }

        return new self(self::configuredKeys($config, usesAppKey: $config->get('audit.chain.key') === null, shouldAllowMissingCurrentKey: false));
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

    /** @return array<string, string> */
    private static function configuredKeys(ConfigRepository $config, bool $usesAppKey, bool $shouldAllowMissingCurrentKey): array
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
            $key = self::keyBytes($configuredKey, $path, $usesAppKey);
            $keyId = hash('sha256', $key);
            $keysById[$keyId] = $key;
        }

        return $keysById;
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

    /** @param string|iterable<string> $canonicalPayload */
    public function verifies(string $storedHash, string|iterable $canonicalPayload): bool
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
