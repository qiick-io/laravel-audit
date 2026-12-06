<?php

declare(strict_types=1);

namespace Qiick\Audit\Enums;

/**
 * The format tags of `content_hash` and `previous_hash` (stored as
 * `<algorithm>:<version>[:<key id>]:<lowercase hex>`, string(255)).
 *
 * Every stored hash names its format, so a chain can move to a new algorithm
 * or key without rewriting history: rows of each format are verified side by
 * side, each with its own algorithm. A tag this release does not know, an
 * untagged digest or a malformed one never verifies (fail closed): a reader
 * must not accept evidence it cannot recompute.
 *
 * @internal audit:seal writes the current format.
 */
enum ActivityHashFormatEnum: string
{
    case Sha256V1 = 'sha256:v1';

    /** The tagged hash of a canonical payload, as stored. */
    public function hash(string $canonicalPayload): string
    {
        return $this->value.':'.hash('sha256', $canonicalPayload);
    }

    /**
     * Whether a stored hash is the hash of this payload in the format its own
     * tag names. Comparison is constant-time on the whole tagged value.
     */
    public static function verify(string $storedHash, string $canonicalPayload): bool
    {
        $tagLength = strrpos($storedHash, ':');

        if ($tagLength === false) {
            return false;
        }

        $format = self::tryFrom(substr($storedHash, 0, $tagLength));

        if ($format === null) {
            return false;
        }

        return hash_equals($format->hash($canonicalPayload), $storedHash);
    }
}
