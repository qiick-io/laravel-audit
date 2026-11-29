<?php

declare(strict_types=1);

namespace Qiick\Audit\Anonymisation;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use JsonException;
use Qiick\Audit\Contracts\AnonymisationReport;
use Qiick\Audit\Contracts\ErasureSubject;
use Qiick\Audit\Contracts\FleetAuditAnonymiserContract;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Support\AuditCommitService;
use Qiick\Audit\Support\SecretAttributeFloor;
use RuntimeException;
use stdClass;
use UnexpectedValueException;

/**
 * The default AuditAnonymiser (design §5).
 *
 * For every row whose causer or subject is one of the subject's morph refs
 * (compared through the stored morph type, so a morph map is honoured, A7):
 * - every personal key in `properties` and `attribute_changes`, at any depth
 *   and in any spelling (`firstName`, `last-name`, `Phone Number`, compared
 *   like the secret floor), gets the tombstone: ip, ip_address, user_agent,
 *   email, username, name, first_name, last_name and `audit.personal_keys`;
 * - every string, in those JSON columns and in `description`, has the
 *   subject's identifiers replaced by the tombstone as whole tokens, then
 *   every email address and phone-like sequence (A14);
 * - `anonymised_at` is set.
 *
 * Scrubbing is a single pass: each identifier form is applied once (tombstone
 * excluded), mailbox tokens are compared to email identifiers, then generic
 * patterns run. If an identifier form still matches, the whole string becomes
 * the tombstone (fail closed). It never deletes a row and never changes the
 * event, the log, the timestamps or the morphs (A8). It is idempotent: a row
 * whose content does not change and that is already marked is skipped. Rows
 * are read lazily in chunks by id, inside one transaction.
 *
 * @api The default AuditAnonymiser binding.
 */
final class ActivityAnonymiser implements FleetAuditAnonymiserContract
{
    /** Email addresses, the most common PII in free text. */
    private const string EMAIL_PATTERN = '/[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}/i';

    /**
     * Mailbox tokens in plain, `%40`, or `\u0040` form (and percent / `\uXXXX`
     * escapes inside the local-part or domain) so a complete address can be
     * compared to an email identifier after decoding.
     */
    private const string MAILBOX_PATTERN = '/(?:\\\\u[0-9a-f]{4}|%[0-9a-f]{2}|[A-Z0-9._%+-])+(?:@|%40|\\\\u0040)(?:\\\\u[0-9a-f]{4}|%[0-9a-f]{2}|[A-Z0-9.-])+\.[A-Z]{2,}/i';

    /**
     * Phone-like sequences: 8 to 15 digits (E.164), with an optional `+` and
     * spaces, dots, dashes or brackets between them. A sequence glued to a
     * letter, a slash, a colon or a dash (UUIDs, ULIDs, hashes, URLs, times)
     * or to a decimal point is not a phone number; dates are kept apart in
     * scrubText().
     */
    private const string PHONE_PATTERN = '/(?<![\w\/:-]|\d\.)\+?\d(?:[ ().-]{0,2}\d){7,14}(?![\w\/:-]|\.\d)/u';

    /**
     * The keys every erasure scrubs, before `audit.personal_keys`.
     *
     * @return list<string>
     */
    public static function builtInPersonalKeys(): array
    {
        return ['ip', 'ip_address', 'user_agent', 'email', 'username', 'name', 'first_name', 'last_name'];
    }

    public function anonymise(ErasureSubject $subject): AnonymisationReport
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();

        return $connection->transaction(function () use ($activityModel, $connection, $subject): AnonymisationReport {
            $counts = $this->scrubRows($activityModel, $subject);
            AuditCommitService::afterCommit($connection, fn () => event(new ActivityAnonymisedEvent($counts['anonymised'], $subject->refs)));

            return new AnonymisationReport($counts['anonymised']);
        });
    }

    public function anonymiseForErasure(
        Activity $activityModel,
        ErasureSubject $subject,
        array $publicIds,
        ?string $organisationId,
        string $mode,
        bool $isDryRun,
    ): ErasureReport {
        $counts = $this->scrubRows($activityModel, $subject, $publicIds, $organisationId, $isDryRun);
        $table = $activityModel->getTable();

        return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, [
            $table => self::storeCounts($counts['anonymised'], $counts['kept']),
            'cleartext:'.$table.'.'.Activity::idColumn('subject_id') => self::storeCounts(0, $counts['subjectIds']),
            'cleartext:'.$table.'.'.Activity::idColumn('causer_id') => self::storeCounts(0, $counts['causerIds']),
        ]);
    }

    /** @return array{deleted: int, anonymised: int, kept: int, reason: ?string} */
    private static function storeCounts(int $anonymised, int $kept): array
    {
        return [
            'deleted' => 0,
            'anonymised' => $anonymised,
            'kept' => $kept,
            'reason' => $kept > 0 ? 'legal_obligation' : null,
        ];
    }

    /**
     * The same scan plans and applies scrubbing, so the dry run predicts the
     * real run without issuing any write. Real runs lock by primary key to
     * avoid InnoDB range locks during the candidate scan at REPEATABLE READ.
     *
     * @param  list<string>  $publicIds  Empty for the original anonymiser API.
     * @return array{anonymised: int, kept: int, subjectIds: int, causerIds: int}
     */
    private function scrubRows(
        Activity $activityModel,
        ErasureSubject $subject,
        array $publicIds = [],
        ?string $organisationId = null,
        bool $isDryRun = false,
    ): array {
        // A tombstone the patterns match would be scrubbed again on every run.
        if ($this->scrubText($subject->tombstone, [], "\0") !== $subject->tombstone) {
            throw new InvalidArgumentException('The tombstone must not look like an email address or a phone number.');
        }

        $personalKeys = $this->personalKeys();
        $identifiers = $subject->identifiers;
        usort($identifiers, fn (string $left, string $right): int => mb_strlen($right) <=> mb_strlen($left));

        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $subjectIdColumn = Activity::idColumn('subject_id');
        $causerIdColumn = Activity::idColumn('causer_id');
        $query = $connection->table($table)
            ->select(['id', 'description', 'properties', 'attribute_changes', 'anonymised_at', 'subject_type', 'causer_type', $subjectIdColumn, $causerIdColumn])
            ->where(function (Builder $query) use ($subject, $subjectIdColumn, $causerIdColumn, $publicIds): void {
                foreach ($subject->refs as $ref) {
                    $query
                        ->orWhere(fn (Builder $refQuery) => $refQuery->where('subject_type', $ref->type)->where($subjectIdColumn, $ref->id))
                        ->orWhere(fn (Builder $refQuery) => $refQuery->where('causer_type', $ref->type)->where($causerIdColumn, $ref->id));
                }

                if ($publicIds !== []) {
                    // Reserved attribution also links a user who created a
                    // key used by another causer. JSON selectors let Laravel
                    // choose the appropriate SQL for each database engine.
                    foreach ([$subjectIdColumn, $causerIdColumn, 'properties->api_key_id', 'properties->api_key_created_by'] as $selector) {
                        $query->orWhereIn(new LowercaseAuditColumnExpression($selector), $publicIds);
                    }
                }
            });

        if ($organisationId !== null) {
            $query->where('organisation_id', $organisationId);
        }

        $candidates = $isDryRun ? $query : (clone $query)->select('id');
        $counts = ['anonymised' => 0, 'kept' => 0, 'subjectIds' => 0, 'causerIds' => 0];

        foreach ($candidates->lazyById() as $row) {
            if (! $isDryRun) {
                // Read the current values and recheck ownership after the scan.
                // Retention may have removed the row or another erasure scrubbed it.
                $row = (clone $query)->where('id', $row->id)->lockForUpdate()->first();

                if ($row === null) {
                    continue;
                }
            }

            $properties = self::tryDecodeJsonColumn($row, 'properties');
            $hasSubjectRef = self::hasMorph($row->subject_type, $row->{$subjectIdColumn}, $subject, $publicIds);
            $hasCauserRef = self::hasMorph($row->causer_type, $row->{$causerIdColumn}, $subject, $publicIds);
            // The older API scrubs every row selected by its original
            // database predicates. Fleet runs verify exact ownership because
            // a case-insensitive collation can return broader matches.
            $hasMorph = $publicIds === [] || $hasSubjectRef || $hasCauserRef;
            $hasCredential = self::hasPublicId(data_get($properties ?? new stdClass, 'api_key_id'), $publicIds);
            $hasCreator = self::hasPublicId(data_get($properties ?? new stdClass, 'api_key_created_by'), $publicIds);
            $isOwnActivity = $hasMorph || $hasCredential;

            if (! $isOwnActivity && ! $hasCreator) {
                continue;
            }

            $counts['kept']++;
            $counts['subjectIds'] += $hasSubjectRef ? 1 : 0;
            $counts['causerIds'] += $hasCauserRef ? 1 : 0;
            // A row the person only caused about another subject is evidence
            // about that subject: `properties` (the request's context) lose
            // every personal key; the subject's `attribute_changes` keep their
            // keys and only the person's identifiers (including encoded forms
            // and numeric phones) are replaced — never generic email/phone
            // patterns, which would wipe the other subject's contacts
            // (decision 2026-11-27). Acting through their API key is still
            // "only caused": the credential links them as actor, not as subject.
            // Both morph columns must be present: a legacy type without an id
            // is not "another subject".
            $hasOtherSubject = $row->subject_type !== null && $row->{$subjectIdColumn} !== null;
            $isCauserOnly = ! $hasSubjectRef
                && $hasOtherSubject
                && ($hasCauserRef || $hasCredential);
            $propertyKeys = $isOwnActivity ? $personalKeys : [];

            // The request credential prefix names the actor. Scrub it when this
            // person caused the row or acted through their key — not when they
            // are only the subject and someone else's key is on the request.
            if ($hasCauserRef || $hasCredential) {
                $propertyKeys = [...$propertyKeys, 'apikeyprefix'];
            }

            $updates = $this->rowUpdates(
                $row,
                $properties,
                $subject->tombstone,
                $propertyKeys,
                $isCauserOnly ? [] : $propertyKeys,
                $identifiers,
                shouldScrubPropertyPatterns: $isOwnActivity,
                shouldScrubChangePatterns: $isOwnActivity && ! $isCauserOnly,
            );

            if ($updates === [] && $row->anonymised_at !== null) {
                continue;
            }

            if (! $isDryRun) {
                $updates['anonymised_at'] = $activityModel->fromDateTime(Carbon::now('UTC'));
                $connection->table($table)->where('id', $row->id)->update($updates);
            }

            $counts['anonymised']++;
        }

        return $counts;
    }

    /** @param list<string> $publicIds */
    private static function hasMorph(mixed $type, mixed $id, ErasureSubject $subject, array $publicIds): bool
    {
        $refs = array_map(fn ($ref): array => [$ref->type, $ref->id], $subject->refs);

        return in_array([$type, $id], $refs, true) || self::hasPublicId($id, $publicIds);
    }

    /** @param list<string> $publicIds */
    private static function hasPublicId(mixed $value, array $publicIds): bool
    {
        return is_string($value) && in_array(strtolower($value), $publicIds, true);
    }

    /**
     * Attribution alone can link somebody else's activity to a creator.
     * Scrub the supplied identifiers there without blanking the other
     * person's names, email addresses, IP address or user agent.
     *
     * @param  list<string>  $propertyKeys  scrubbed in `properties`, normalised (SecretAttributeFloor::normalise())
     * @param  list<string>  $changeKeys  scrubbed in `attribute_changes`, normalised
     * @param  list<string>  $identifiers  longest first
     * @return array<string, string>
     */
    private function rowUpdates(
        stdClass $row,
        mixed $properties,
        string $tombstone,
        array $propertyKeys,
        array $changeKeys,
        array $identifiers,
        bool $shouldScrubPropertyPatterns,
        bool $shouldScrubChangePatterns,
    ): array {
        $updates = [];

        $description = self::stringColumn($row, 'description');
        $scrubbedDescription = $this->scrubText(
            $description,
            $identifiers,
            $tombstone,
            $shouldScrubPropertyPatterns,
        );

        if ($scrubbedDescription !== $description) {
            $updates['description'] = $scrubbedDescription;
        }

        $scrubbedProperties = $this->scrubJsonColumn(
            $row,
            'properties',
            $properties,
            $propertyKeys,
            $identifiers,
            $tombstone,
            $shouldScrubPropertyPatterns,
        );

        if ($scrubbedProperties !== null) {
            $updates['properties'] = $scrubbedProperties;
        }

        $changes = self::tryDecodeJsonColumn($row, 'attribute_changes');
        $scrubbedChanges = $this->scrubJsonColumn(
            $row,
            'attribute_changes',
            $changes,
            $changeKeys,
            $identifiers,
            $tombstone,
            $shouldScrubChangePatterns,
        );

        if ($scrubbedChanges !== null) {
            $updates['attribute_changes'] = $scrubbedChanges;
        }

        return $updates;
    }

    /**
     * Scrub a JSON column. When PHP cannot decode or re-encode what the DB
     * stored, scrub the raw string; if that is not valid JSON either, fail
     * closed to `{}`. Untouched columns keep their exact stored bytes.
     *
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     */
    private function scrubJsonColumn(
        stdClass $row,
        string $column,
        mixed $decoded,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
    ): ?string {
        if ($row->{$column} === null) {
            return null;
        }

        $raw = self::stringColumn($row, $column);

        if ($decoded === null && $raw !== 'null') {
            return $this->scrubJsonAsText($raw, $identifiers, $tombstone, $shouldScrubPatterns);
        }

        $isDirty = false;
        $scrubbed = $this->scrubValue($decoded, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns, $isDirty);

        if (! $isDirty) {
            return null;
        }

        try {
            return json_encode($scrubbed, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
        } catch (JsonException) {
            return '{}';
        }
    }

    /**
     * @param  list<string>  $identifiers
     */
    private function scrubJsonAsText(
        string $raw,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
    ): ?string {
        $scrubbed = $this->scrubText($raw, $identifiers, $tombstone, $shouldScrubPatterns);

        if ($scrubbed === $raw) {
            return null;
        }

        try {
            json_decode($scrubbed, flags: JSON_THROW_ON_ERROR);

            return $scrubbed;
        } catch (JsonException) {
            return '{}';
        }
    }

    /**
     * Decode when PHP can; null means "unreadable, scrub as text" (except the
     * JSON null literal, which decodes to null with a readable raw of `null`).
     */
    private static function tryDecodeJsonColumn(stdClass $row, string $column): mixed
    {
        if ($row->{$column} === null) {
            return null;
        }

        try {
            return json_decode(self::stringColumn($row, $column), flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
    }

    /**
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     */
    private function scrubValue(
        mixed $value,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
        bool &$isDirty,
    ): mixed {
        if (is_string($value)) {
            $scrubbed = $this->scrubText($value, $identifiers, $tombstone, $shouldScrubPatterns);

            if ($scrubbed !== $value) {
                $isDirty = true;
            }

            return $scrubbed;
        }

        if (is_int($value) || is_float($value)) {
            if ($this->scalarMatchesIdentifier((string) $value, $identifiers)) {
                $isDirty = true;

                return $tombstone;
            }

            return $value;
        }

        if ($value instanceof stdClass) {
            $scrubbed = new stdClass;

            // get_object_vars yields int keys for {"42":…}; cast for comparisons.
            foreach (get_object_vars($value) as $key => $nestedValue) {
                $keyName = is_string($key) ? $key : (string) $key;

                // Drop only map entries keyed by a full identity id (UUID). Never
                // delete structural keys that happen to equal a username ("old").
                if ($this->isRemovableIdentityKey($keyName, $identifiers)) {
                    $isDirty = true;

                    continue;
                }

                $scrubbed->{$keyName} = $this->scrubKeyOrValue(
                    $keyName,
                    $nestedValue,
                    $personalKeys,
                    $identifiers,
                    $tombstone,
                    $shouldScrubPatterns,
                    $isDirty,
                );
            }

            return $scrubbed;
        }

        if (! is_array($value)) {
            return $value;
        }

        $scrubbed = [];

        foreach ($value as $key => $nestedValue) {
            if (is_string($key) && $this->isRemovableIdentityKey($key, $identifiers)) {
                $isDirty = true;

                continue;
            }

            $scrubbed[$key] = is_string($key)
                ? $this->scrubKeyOrValue(
                    $key,
                    $nestedValue,
                    $personalKeys,
                    $identifiers,
                    $tombstone,
                    $shouldScrubPatterns,
                    $isDirty,
                )
                : $this->scrubValue($nestedValue, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns, $isDirty);
        }

        return $scrubbed;
    }

    /**
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     */
    private function scrubKeyOrValue(
        string $key,
        mixed $nestedValue,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
        bool &$isDirty,
    ): mixed {
        if (in_array(SecretAttributeFloor::normalise($key), $personalKeys, true)) {
            if ($nestedValue !== $tombstone) {
                $isDirty = true;
            }

            return $tombstone;
        }

        return $this->scrubValue($nestedValue, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns, $isDirty);
    }

    /**
     * Single pass: each identifier form once (tombstone excluded), then
     * complete mailbox tokens, then optional email/phone patterns. If an
     * identifier form still matches, the whole value becomes the tombstone.
     *
     * @param  list<string>  $identifiers  longest first
     */
    private function scrubText(
        string $text,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns = true,
    ): string {
        // Treat the configured tombstone as text, even if it contains "$1".
        $replacement = static fn (): string => $tombstone;
        $forms = ErasureSubject::identifierForms($identifiers);

        foreach ($forms as $form) {
            $text = preg_replace_callback(
                ErasureSubject::tokenPattern($form),
                // Always write the configured tombstone (normalises case like ERASED→erased).
                $replacement,
                $text,
            ) ?? throw new RuntimeException('An identifier could not be scrubbed.');
        }

        $emailIdentifiers = array_values(array_filter(
            $identifiers,
            fn (string $identifier): bool => str_contains($identifier, '@'),
        ));

        if ($emailIdentifiers !== []) {
            $text = $this->scrubMailboxTokens($text, $emailIdentifiers, $tombstone);
        }

        if ($shouldScrubPatterns) {
            $text = preg_replace_callback(
                self::EMAIL_PATTERN,
                fn (array $match): string => ErasureSubject::sameToken($match[0], $tombstone) ? $match[0] : $tombstone,
                $text,
            ) ?? throw new RuntimeException('Email addresses could not be scrubbed.');

            $text = preg_replace_callback(
                self::PHONE_PATTERN,
                function (array $match) use ($tombstone): string {
                    if (preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $match[0]) === 1 || ErasureSubject::sameToken($match[0], $tombstone)) {
                        return $match[0];
                    }

                    return $tombstone;
                },
                $text,
            ) ?? throw new RuntimeException('Phone numbers could not be scrubbed.');
        }

        // Fail closed only on a remaining match that is not already the tombstone
        // (case-insensitive forms would otherwise match the replacement itself).
        if (! ErasureSubject::sameToken($text, $tombstone) && self::textStillContainsIdentifier($text, $forms, $tombstone)) {
            return $tombstone;
        }

        return $text;
    }

    /**
     * @param  list<string>  $forms
     */
    private static function textStillContainsIdentifier(string $text, array $forms, string $tombstone): bool
    {
        foreach ($forms as $form) {
            if (preg_match_all(ErasureSubject::tokenPattern($form), $text, $matches) === false) {
                continue;
            }

            foreach ($matches[0] as $match) {
                if (! ErasureSubject::sameToken($match, $tombstone)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param  list<string>  $emailIdentifiers
     */
    private function scrubMailboxTokens(string $text, array $emailIdentifiers, string $tombstone): string
    {
        return preg_replace_callback(
            self::MAILBOX_PATTERN,
            function (array $match) use ($emailIdentifiers, $tombstone): string {
                $canonical = self::canonicalMailbox($match[0]);

                foreach ($emailIdentifiers as $emailIdentifier) {
                    if (ErasureSubject::sameToken($canonical, $emailIdentifier)) {
                        return $tombstone;
                    }
                }

                return $match[0];
            },
            $text,
        ) ?? throw new RuntimeException('Mailbox tokens could not be scrubbed.');
    }

    private static function canonicalMailbox(string $token): string
    {
        $token = str_ireplace(['\\u0040', '%40'], '@', $token);
        $token = preg_replace_callback(
            '/\\\\u([0-9a-f]{4})/i',
            fn (array $match): string => mb_chr((int) hexdec($match[1]), 'UTF-8'),
            $token,
        ) ?? $token;

        return rawurldecode($token);
    }

    /**
     * @param  list<string>  $identifiers
     */
    private function isRemovableIdentityKey(string $key, array $identifiers): bool
    {
        foreach ($identifiers as $identifier) {
            if (! self::isUuidLike($identifier)) {
                continue;
            }

            if (ErasureSubject::sameToken($key, $identifier)) {
                return true;
            }
        }

        return false;
    }

    private static function isUuidLike(string $value): bool
    {
        return preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i', $value) === 1;
    }

    /**
     * @param  list<string>  $identifiers
     */
    private function scalarMatchesIdentifier(string $value, array $identifiers): bool
    {
        foreach (ErasureSubject::identifierForms($identifiers) as $identifier) {
            if (ErasureSubject::sameToken($value, $identifier)) {
                return true;
            }
        }

        return false;
    }

    private static function stringColumn(stdClass $row, string $column): string
    {
        $value = $row->{$column};

        if (! is_string($value)) {
            throw new UnexpectedValueException("activity_log.{$column} must be read as a string.");
        }

        return $value;
    }

    /**
     * @return list<string> normalised
     */
    private function personalKeys(): array
    {
        $configuredKeys = config('audit.personal_keys');

        if (! is_array($configuredKeys)) {
            throw new InvalidArgumentException('audit.personal_keys must be a list of property keys.');
        }

        $personalKeys = array_map(SecretAttributeFloor::normalise(...), self::builtInPersonalKeys());

        foreach ($configuredKeys as $configuredKey) {
            if (! is_string($configuredKey)) {
                throw new InvalidArgumentException('audit.personal_keys must be a list of property keys.');
            }

            $personalKeys[] = SecretAttributeFloor::normalise($configuredKey);
        }

        return $personalKeys;
    }
}
