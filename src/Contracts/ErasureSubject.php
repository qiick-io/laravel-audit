<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use InvalidArgumentException;

/**
 * The data subject whose audit data an erasure anonymises (design §4, §5).
 *
 * The tombstone replaces each personal value. Identifier forms used while
 * scrubbing (URL- and `\uXXXX`-encoded) must not match inside the tombstone,
 * or a single replacement would create another match. Replacing the entire
 * tombstone with itself is safe.
 *
 * @api
 */
// @pest-arch-ignore-next-line — design §4: readonly value object under Contracts/, not an interface
final readonly class ErasureSubject
{
    /**
     * @param  list<MorphRef>  $refs  every model that identifies the person: user, principals, keys
     * @param  list<string>  $identifiers  emails, usernames and names to scrub from free text
     */
    public function __construct(public array $refs, public string $tombstone, public array $identifiers = [])
    {
        if ($refs === [] || array_filter($refs, fn (mixed $ref): bool => ! $ref instanceof MorphRef) !== []) {
            throw new InvalidArgumentException('An erasure subject needs at least one morph ref.');
        }

        if (trim($tombstone) === '') {
            throw new InvalidArgumentException('The tombstone must not be empty.');
        }

        foreach ($identifiers as $identifier) {
            if (! is_string($identifier) || trim($identifier) === '') {
                throw new InvalidArgumentException('An identifier must be a non-empty string.');
            }

            foreach (self::identifierForms([$identifier]) as $form) {
                // A match of the whole tombstone is replacing it with itself — allowed
                // (e.g. identifier ERASED with tombstone erased). A shorter match inside
                // the tombstone would never settle.
                if (preg_match(self::tokenPattern($form), $tombstone, $matches) === 1
                    && ! self::sameToken($matches[0], $tombstone)) {
                    throw new InvalidArgumentException('The tombstone must not contain an identifier, or erasure would never settle.');
                }
            }
        }
    }

    /**
     * @param  list<string>  $identifiers
     * @return list<string> longest first, with URL- and unicode-encoded forms
     */
    public static function identifierForms(array $identifiers): array
    {
        $forms = [];

        foreach ($identifiers as $identifier) {
            $forms[] = $identifier;

            $urlEncoded = rawurlencode($identifier);

            if ($urlEncoded !== $identifier) {
                $forms[] = $urlEncoded;
            }

            if (str_contains($identifier, '@')) {
                $forms[] = str_replace('@', '\\u0040', $identifier);
            }

            // Spaces as \\u0020 (Ada\\u0020Lovelace in JSON text).
            if (str_contains($identifier, ' ')) {
                $forms[] = str_replace(' ', '\\u0020', $identifier);
            }
        }

        usort($forms, fn (string $left, string $right): int => mb_strlen($right) <=> mb_strlen($left));

        return $forms;
    }

    /**
     * @internal Match a scrub token at shared name/email boundaries.
     *
     * Email-shaped tokens (literal `@`, `%40`, or `\u0040`) use mailbox
     * boundaries so `ada@example.test` does not match inside
     * `billing.ada@example.test` or `billing+ada@example.test`, while a
     * trailing sentence period after the TLD still matches.
     */
    public static function tokenPattern(string $token): string
    {
        if (self::isEmailShaped($token)) {
            return '/(?<![\p{L}\p{N}._%+-])'.preg_quote($token, '/').'(?![\p{L}\p{N}_%+-]|\.[\p{L}\p{N}])/iu';
        }

        return '/(?<![\p{L}\p{N}])'.preg_quote($token, '/').'(?![\p{L}\p{N}])/iu';
    }

    /** @internal */
    public static function sameToken(string $left, string $right): bool
    {
        return mb_strtolower($left, 'UTF-8') === mb_strtolower($right, 'UTF-8');
    }

    private static function isEmailShaped(string $token): bool
    {
        $normalised = strtolower($token);

        return str_contains($normalised, '@')
            || str_contains($normalised, '%40')
            || str_contains($normalised, '\\u0040');
    }
}
