<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Illuminate\Support\Str;
use InvalidArgumentException;

/**
 * The data subject whose audit data an erasure anonymises.
 *
 * The tombstone replaces each personal value. Identifier forms used while
 * scrubbing (URL- and `\uXXXX`-encoded) must not match inside the tombstone,
 * or a single replacement would create another match. Replacing the entire
 * tombstone with itself is safe.
 *
 * @api
 */
final readonly class ErasureSubjectData
{
    /** Characters allowed in an unquoted mailbox local part, apart from dots. */
    private const string MAILBOX_ATOM = '\p{L}\p{M}\p{N}_!#$%&\x27*+\/=?^\x60{|}~\-';

    /** @var list<string> Verified email addresses, recorded IP literals and public UUIDs to scrub. */
    public array $identifiers;

    /**
     * @param  list<MorphReferenceData>  $refs  every model that identifies the person: user, principals, keys
     * @param  list<string>  $identifiers  verified email addresses and recorded IP literals
     * @param  list<string>  $publicIds  the person's public UUIDs
     */
    public function __construct(public array $refs, public string $tombstone, array $identifiers = [], public array $publicIds = [])
    {
        if ($refs === [] || array_filter($refs, fn (mixed $ref): bool => ! $ref instanceof MorphReferenceData) !== []) {
            throw new InvalidArgumentException('An erasure subject needs at least one morph ref.');
        }

        if (trim($tombstone) === '') {
            throw new InvalidArgumentException('The tombstone must not be empty.');
        }

        $contactIdentifiers = [];

        foreach ($identifiers as $identifier) {
            if (! is_string($identifier) || trim($identifier) === '') {
                throw new InvalidArgumentException('An identifier must be a non-empty string.');
            }

            // Older callers may still supply names. Only verified contacts may be used for a text match.
            if (self::isEmailAddress($identifier) || filter_var($identifier, FILTER_VALIDATE_IP) !== false) {
                $contactIdentifiers[] = $identifier;
            }
        }

        if (array_filter($publicIds, fn (mixed $publicId): bool => ! Str::isUuid($publicId)) !== []) {
            throw new InvalidArgumentException('A public identifier must be a UUID.');
        }

        $this->identifiers = [...$contactIdentifiers, ...$publicIds];

        foreach ($this->identifiers as $identifier) {
            foreach (self::identifierForms([$identifier]) as $form) {
                // A match of the whole tombstone is replacing it with itself — allowed
                // A shorter match inside the tombstone would never settle.
                if (preg_match(self::tokenPattern($form), $tombstone, $matches) === 1
                    && ! self::sameToken($matches[0], $tombstone)) {
                    throw new InvalidArgumentException('The tombstone must not contain an identifier, or erasure would never settle.');
                }
            }
        }
    }

    /**
     * @internal
     *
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
                $forms[] = str_replace('@', '\u0040', $identifier);
            }

            // Spaces as \u0020 (Ada\u0020Lovelace in JSON text).
            if (str_contains($identifier, ' ')) {
                $forms[] = str_replace(' ', '\u0020', $identifier);
            }
        }

        usort($forms, fn (string $left, string $right): int => mb_strlen($right) <=> mb_strlen($left));

        return $forms;
    }

    /**
     * Match a contact or UUID at whole-token boundaries.
     *
     * Email-shaped tokens (literal `@`, `%40`, or `\u0040`) use mailbox
     * boundaries so `ada@example.test` does not match inside
     * `billing.ada@example.test` or `billing+ada@example.test`, while a
     * trailing sentence period after the TLD still matches.
     *
     * @internal
     */
    public static function tokenPattern(string $token): string
    {
        $literal = preg_quote($token, '/');

        if (self::isEmailShaped($token)) {
            // Field values can follow query separators. An apostrophe at the
            // start of a token can quote it, while an interior apostrophe joins it.
            $atom = self::MAILBOX_ATOM.'@';
            $start = '(?:(?<!['.$atom.'])(?<!['.$atom.']\.)'
                .'|(?:[?&]|(?<!['.$atom.'.]))[a-z_][a-z0-9_\-]*+=\K|(?<=\x27)(?<!['.$atom.']\x27))';

            return '/'.$start.$literal.'(?![\p{L}\p{M}\p{N}_%+@\-]|\.[\p{L}\p{M}\p{N}])/iu';
        }

        $decoded = rawurldecode($token);

        if (filter_var($decoded, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return '/(?<![\p{L}\p{M}\p{N}_:%\/\-])'.$literal.'(?![\p{L}\p{M}\p{N}_:%\/\-]|\.\d)/iu';
        }

        if (filter_var($decoded, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            // A colon may separate a label or port, or mark an IPv4-mapped address.
            return '/(?<![\p{L}\p{M}\p{N}_%\/\-]|\d\.|:ffff:)'.$literal.'(?![\p{L}\p{M}\p{N}_%\/\-]|\.\d)/iu';
        }

        return '/(?<![\p{L}\p{M}\p{N}_\-])'.$literal.'(?![\p{L}\p{M}\p{N}_\-])/iu';
    }

    /** @internal */
    public static function sameToken(string $left, string $right): bool
    {
        return mb_strtolower($left, 'UTF-8') === mb_strtolower($right, 'UTF-8');
    }

    /** @internal A literal token remains usable when escape decoding produces unusable text. */
    public static function decodedOrLiteral(?string $decoded, string $literal): string
    {
        return $decoded === null || ! mb_check_encoding($decoded, 'UTF-8') ? $literal : $decoded;
    }

    /** Validate international mailboxes while keeping the original address as the scrub token. */
    private static function isEmailAddress(string $identifier): bool
    {
        $separator = strrpos($identifier, '@');

        if ($separator === false) {
            return false;
        }

        $domain = substr($identifier, $separator + 1);

        if ($domain === '') {
            return false;
        }

        $asciiDomain = idn_to_ascii($domain);

        if ($asciiDomain === false) {
            return false;
        }

        // A verified address may use a single-label domain on a private network.
        $validationDomain = str_contains($asciiDomain, '.') ? $asciiDomain : $asciiDomain.'.test';

        return filter_var(substr($identifier, 0, $separator + 1).$validationDomain, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE) !== false;
    }

    private static function isEmailShaped(string $token): bool
    {
        $normalised = strtolower($token);

        return str_contains($normalised, '@')
            || str_contains($normalised, '%40')
            || str_contains($normalised, '\u0040');
    }
}
