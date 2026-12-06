<?php

declare(strict_types=1);

namespace Qiick\Audit\Enums;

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

    /** The tag and digest together are compared when verifying a row. */
    public function hash(string $canonicalPayload, #[SensitiveParameter] ?string $key = null, ?string $keyId = null): string
    {
        if ($this === self::Sha256V1) {
            return $this->value.':'.hash('sha256', $canonicalPayload);
        }

        if ($key === null || $keyId === null) {
            throw new LogicException('A keyed audit hash requires a key and key id.');
        }

        return $this->value.':'.$keyId.':'.hash_hmac('sha256', $canonicalPayload, $key);
    }
}
