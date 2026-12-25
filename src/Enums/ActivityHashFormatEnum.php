<?php

declare(strict_types=1);

namespace Qiick\Audit\Enums;

use HashContext;
use LogicException;
use SensitiveParameter;

/**
 * The stored digest formats. Their tags allow a verifier to identify the
 * algorithm, canonical payload version and, for HMAC, the signing key.
 *
 * @internal
 */
enum ActivityHashFormatEnum: string
{
    case Sha256V1 = 'sha256:v1';
    case HmacSha256V1 = 'hmac-sha256:v1';

    /**
     * The tag and digest together are compared when verifying a row.
     *
     * @param  string|iterable<string>  $canonicalPayload  in parts when a large value must not be copied into one string
     */
    public function hash(string|iterable $canonicalPayload, #[SensitiveParameter] ?string $key = null, ?string $keyId = null): string
    {
        if ($this === self::Sha256V1) {
            return $this->value.':'.self::digest(hash_init('sha256'), $canonicalPayload);
        }

        if ($key === null || $keyId === null) {
            throw new LogicException('A keyed audit hash requires a key and key id.');
        }

        return $this->value.':'.$keyId.':'.self::digest(hash_init('sha256', HASH_HMAC, $key), $canonicalPayload);
    }

    /** @param string|iterable<string> $canonicalPayload */
    private static function digest(HashContext $context, string|iterable $canonicalPayload): string
    {
        foreach (is_string($canonicalPayload) ? [$canonicalPayload] : $canonicalPayload as $part) {
            hash_update($context, $part);
        }

        return hash_final($context);
    }
}
