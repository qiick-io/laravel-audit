<?php

declare(strict_types=1);

namespace Qiick\Audit\Anonymisation;

use Carbon\CarbonImmutable;
use Generator;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use JsonException;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureBatchData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\ActivityPageService;
use Qiick\Audit\Services\AuditCommitService;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\SecretAttributeFloorService;
use RuntimeException;
use SensitiveParameter;
use stdClass;
use UnexpectedValueException;

/**
 * The default AuditAnonymiser (decision 2026-11-29).
 *
 * For every row whose causer or subject is one of the subject's morph refs
 * (compared through the stored morph type, so a morph map is honoured, A7):
 * - every personal key in `properties` and `attribute_changes`, at any depth
 *   and in any spelling, gets the tombstone;
 * - every free-text string is decoded (`\uXXXX` including surrogate pairs,
 *   `%XX`), NFC-normalised, then has exact identifier tokens removed in one
 *   pass with Unicode letter boundaries; undecodable values become the
 *   tombstone (fail closed per value, never the whole JSON column);
 * - optional generic email/phone patterns run once and must leave no further
 *   match, or the value becomes the tombstone;
 * - `anonymised_at` is set.
 *
 * A row under legal hold (`retain_until` still ahead, UTC) is counted as
 * kept and left unchanged: erasure runs again after the hold, or the
 * retention prune deletes the row once hold and floor have passed.
 *
 * It never deletes a row and never changes the event, the log, the
 * timestamps, the morphs or the principal columns (A8). Stored JSON or free text that PHP cannot decode
 * is scrubbed as text. If a pattern cannot read it either, the erasure stops and is rolled back.
 * It is idempotent: a row whose content does not change and that is already
 * marked is skipped. Rows are read in id order inside one transaction, in
 * pages bounded by count and size.
 *
 * @api The default AuditAnonymiser binding.
 */
final class ActivityAnonymiser implements AuditAnonymiserContract
{
    /** Keep slash, equals and other separators in the surrounding audit text. */
    private const string GENERIC_EMAIL_PATTERN = '/(?:(?<![\p{L}\p{N}._%+-])|\G[._%+-]\K)[\p{L}\p{N}._%+-]++@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.[\p{L}]{2,}(?![\p{L}\p{N}])/iu';

    /**
     * Mailboxes with Unicode local-parts and letter-aware edges (A14).
     * ASCII-only local parts would mask the suffix of `é.ada@…` and leave the
     * full IDN address unmatched after restore. A match starts where a run
     * of local-part characters starts, or one separator after the previous address,
     * and never gives local-part characters back, so a long value
     * of dotted words is read once instead of once per dot.
     * The dot-atom characters follow ErasureSubjectData::MAILBOX_ATOM.
     */
    private const string MAILBOX_PATTERN = <<<'REGEX'
    /(?:(?<![\p{L}\p{M}\p{N}_!#$%&\x27*+\/=?^\x60{|}~\-.])|\G[._%+-]\K)
    (?:[\p{L}\p{M}\p{N}_!#$%&\x27*+\/=?^\x60{|}~\-.]++|"[^"\\]*+(?:\\.[^"\\]*+)*+")
    @[\p{L}\p{M}\p{N}-]+(?:\.[\p{L}\p{M}\p{N}-]+)*\.[\p{L}]{2,}
    (?:(?![\p{L}\p{M}\p{N}-]|\.[\p{L}\p{M}\p{N}])|(?=-[\p{L}\p{M}\p{N}_!#$%&\x27*+\/=?^\x60{|}~\-.]+@))/iux
    REGEX;

    /**
     * One stored JSON string. Each loop keeps what it read, so a string of any
     * length needs no more stack than a short one: the simpler `(?:\\.|[^"\\])*`
     * fails on a value of about 10 kB.
     */
    private const string JSON_STRING_PATTERN = '"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"';

    /** Placeholder for keeping each mailbox intact during other token matches. */
    private const string MAILBOX_MASK_PREFIX = "\x00MB";

    /**
     * Phone-like sequences: 8 to 15 digits (E.164), with an optional `+` and
     * spaces, dots, dashes or brackets between them. A sequence glued to a
     * letter, a slash, a colon or a dash (UUIDs, ULIDs, hashes, URLs, times)
     * or to a decimal point is not a phone number; dates are kept apart in
     * scrubText().
     */
    private const string PHONE_PATTERN = '/(?<![\w\/:-]|\d\.)\+?\d(?:[ ().-]{0,2}\d){7,14}(?![\w\/:-]|\.\d)/u';

    /**
     * The built-in personal keys, before `audit.personal_keys`.
     *
     * @return list<string>
     */
    public static function builtInPersonalKeys(): array
    {
        return ['ip', 'ip_address', 'user_agent', 'email', 'username', 'name', 'first_name', 'last_name'];
    }

    /**
     * Normalised request-context keys shared by erasure and export.
     *
     * @internal
     *
     * @return list<string>
     */
    public static function requestContextKeys(): array
    {
        return ['ip', 'ipaddress', 'useragent'];
    }

    public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();

        return $connection->transaction(function () use ($activityModel, $connection, $subject): AnonymisationReportData {
            $counts = $this->scrubRows($activityModel, $subject);
            AuditCommitService::afterCommit($connection, fn () => event(new ActivityAnonymisedEvent($counts['anonymised'])));

            return new AnonymisationReportData($counts['anonymised']);
        });
    }

    public function anonymiseForErasure(
        Activity $activityModel,
        ErasureSubjectData $subject,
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
            'cleartext:'.$table.'.subject_morph_uuid' => self::storeCounts(0, $counts['subjectMorphUuids']),
            'cleartext:'.$table.'.causer_morph_uuid' => self::storeCounts(0, $counts['causerMorphUuids']),
            'cleartext:'.$table.'.actor_principal_public_id' => self::storeCounts(0, $counts['actorPrincipalIds']),
            'cleartext:'.$table.'.owner_principal_public_id' => self::storeCounts(0, $counts['ownerPrincipalIds']),
        ]);
    }

    /**
     * Erase a bounded number of one person's entries, for products that erase
     * a long history in steps. The rules are those of AuditEraser::erase(). The
     * entries and their proof are committed together, also inside a transaction
     * of the caller. The product keeps the cursor, repeats the call and comes
     * back when a legal hold ends. No event is dispatched.
     *
     * A database failure is thrown as it is, so the caller can retry a
     * deadlock. Its message can contain the person's data: do not log it.
     *
     * @param  list<string>  $publicIds  the person's user, principal and API key UUIDs, also scrubbed as identifiers
     * @param  int  $afterId  0 for the first batch, then `lastId` of the previous one
     * @param  int  $limit  the entries to read, at most 1,000
     */
    public function anonymiseBatch(
        #[SensitiveParameter] ErasureSubjectData $subject,
        #[SensitiveParameter] array $publicIds,
        int $afterId = 0,
        int $limit = 500,
    ): ErasureBatchData {
        if ($publicIds === [] || array_filter($publicIds, fn (mixed $publicId): bool => ! Str::isUuid($publicId)) !== []) {
            throw new InvalidArgumentException('A batched erasure needs the public UUIDs of the person.');
        }

        if ($limit < 1 || $limit > ActivityChainService::ERASED_ROWS_PER_RECORD) {
            throw new InvalidArgumentException('An erasure batch reads 1 to '.ActivityChainService::ERASED_ROWS_PER_RECORD.' entries.');
        }

        self::assertSafeTombstone($subject->tombstone);
        $publicIds = array_map(strtolower(...), $publicIds);
        // As AuditEraser does: the properties hold the same UUIDs.
        $subject = new ErasureSubjectData($subject->refs, $subject->tombstone, $subject->identifiers, [...$subject->publicIds, ...$publicIds]);
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();

        return $connection->transaction(function () use ($activityModel, $connection, $subject, $publicIds, $afterId, $limit): ErasureBatchData {
            $startedAt = $activityModel->fromDateTime(Carbon::now('UTC'));
            $personalKeys = $this->personalKeys();
            $query = $this->candidateQuery($activityModel, $subject, $publicIds, null);
            // The ids alone decide the cursor, so the size of the entries cannot change it. pluck() alone would still read every selected column.
            $batchIds = ActivityPageService::withoutJsonInSort((clone $query)->select('id')->where('id', '>', $afterId))
                ->orderBy('id')->limit($limit)->pluck('id')->all();
            $anonymisedPublicIds = [];
            $keptIds = [];

            foreach (self::pagedRows((clone $query)->whereIn('id', $batchIds)) as $scanned) {
                $counts = $this->scrubCandidate($activityModel, $query, $scanned, $subject, $publicIds, $personalKeys, $subject->identifiers, false);

                if ($counts === null) {
                    continue;
                }

                if ($counts['anonymised'] === 1) {
                    $anonymisedPublicIds[] = self::stringColumn($scanned, 'public_id');
                } else {
                    $keptIds[] = $scanned->id;
                }
            }

            if ($anonymisedPublicIds !== []) {
                ActivityChainService::recordErasure($connection, $activityModel->getTable(), app(ConfigRepository::class), $anonymisedPublicIds);
            }

            // Compared with the start, so a hold that ended during the batch is
            // looked at again. The locking read sees a hold newer than the snapshot.
            /** @var string|null $heldUntil */
            $heldUntil = $connection->table($activityModel->getTable())->whereIn('id', $keptIds)
                ->where('retain_until', '>', $startedAt)->lockForUpdate()->pluck('retain_until')->min();
            /** @var int|string $lastId */
            $lastId = end($batchIds) ?: $afterId;

            return new ErasureBatchData(
                lastId: (int) $lastId,
                anonymisedRows: count($anonymisedPublicIds),
                heldUntil: $heldUntil === null ? null : CarbonImmutable::parse($heldUntil, 'UTC'),
                hasMoreRows: count($batchIds) === $limit,
            );
        });
    }

    /**
     * Whether erasure and export treat this entry as one of the person's, for a
     * product that hides or revisits entries itself.
     *
     * @param  stdClass  $row  a row of the activity table with all its columns
     * @param  list<string>  $publicIds  the person's user, principal and API key UUIDs; without them only the refs of the subject count
     */
    public static function concernsPerson(stdClass $row, #[SensitiveParameter] ErasureSubjectData $subject, #[SensitiveParameter] array $publicIds): bool
    {
        $ownership = self::rowOwnership($row, $subject, array_map(strtolower(...), $publicIds), Activity::idColumn('subject_id'), Activity::idColumn('causer_id'));

        return $ownership !== null && ($publicIds !== [] || $ownership['hasSubjectRef'] || $ownership['hasCauserRef']);
    }

    /**
     * The rows GDPR Art. 15 / 20 exports for this subject: exactly the rows
     * selected for erasure, with the same organisation scope. Read-only; the
     * export service decides which columns leave the package.
     *
     * @param  list<string>  $publicIds
     * @return Generator<int, array<array-key, mixed>> raw database rows, keyed by column name
     */
    public function ownedRowsForExport(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
    ): iterable {
        $candidateQuery = $this->candidateQuery($activityModel, $subject, $publicIds, $organisationId);
        $subjectIdColumn = Activity::idColumn('subject_id');
        $causerIdColumn = Activity::idColumn('causer_id');

        foreach (self::pagedRows($candidateQuery->select('*')) as $candidate) {
            if (self::rowOwnership($candidate, $subject, $publicIds, $subjectIdColumn, $causerIdColumn) !== null) {
                yield get_object_vars($candidate);
            }
        }
    }

    /**
     * A tombstone the email or phone patterns match would be rewritten on
     * every erasure, so boot and the anonymiser refuse it.
     *
     * @internal
     */
    public static function assertSafeTombstone(string $tombstone): void
    {
        if ((new self)->scrubText($tombstone, [], "\0") !== $tombstone) {
            throw new InvalidArgumentException('The tombstone must not look like an email address or a phone number.');
        }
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
     * @return array{anonymised: int, kept: int, subjectIds: int, causerIds: int, subjectMorphUuids: int, causerMorphUuids: int, actorPrincipalIds: int, ownerPrincipalIds: int}
     */
    private function scrubRows(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds = [],
        ?string $organisationId = null,
        bool $isDryRun = false,
    ): array {
        self::assertSafeTombstone($subject->tombstone);

        $personalKeys = $this->personalKeys();
        // identifierForms() sorts scrub tokens; identifier order itself does not matter.
        $identifiers = $subject->identifiers;
        $query = $this->candidateQuery($activityModel, $subject, $publicIds, $organisationId);
        $counts = ['anonymised' => 0, 'kept' => 0, 'subjectIds' => 0, 'causerIds' => 0, 'subjectMorphUuids' => 0, 'causerMorphUuids' => 0, 'actorPrincipalIds' => 0, 'ownerPrincipalIds' => 0];
        $anonymisedPublicIds = [];

        // Unlocked, chunked scan by id: decide ownership from the page row, then
        // lock and recheck only eligible ids. Locking every properties-bearing
        // candidate would wait on unrelated rows held by other sessions.
        foreach (self::pagedRows($query) as $scanned) {
            $rowCounts = $this->scrubCandidate(
                $activityModel,
                $query,
                $scanned,
                $subject,
                $publicIds,
                $personalKeys,
                $identifiers,
                $isDryRun,
            );

            if ($rowCounts === null) {
                continue;
            }

            foreach ($rowCounts as $countName => $rowCount) {
                $counts[$countName] += $rowCount;
            }

            if ($rowCounts['anonymised'] === 1 && is_string($scanned->public_id)) {
                $anonymisedPublicIds[] = $scanned->public_id;
            }

            // One proof covers at most ERASED_ROWS_PER_RECORD ids, the same
            // chunks recordErasure() would cut from the full list.
            if (! $isDryRun && count($anonymisedPublicIds) === ActivityChainService::ERASED_ROWS_PER_RECORD) {
                ActivityChainService::recordErasure($activityModel->getConnection(), $activityModel->getTable(), app(ConfigRepository::class), $anonymisedPublicIds, $organisationId);
                $anonymisedPublicIds = [];
            }
        }

        // The proof authenticates what survives after the personal salt is gone.
        if (! $isDryRun && $anonymisedPublicIds !== []) {
            ActivityChainService::recordErasure($activityModel->getConnection(), $activityModel->getTable(), app(ConfigRepository::class), $anonymisedPublicIds, $organisationId);
        }

        return $counts;
    }

    /**
     * The candidates in id order, in pages bounded by count and size.
     *
     * @return Generator<int, stdClass>
     */
    private static function pagedRows(Builder $candidates): Generator
    {
        return ActivityPageService::rows($candidates, ['description', 'properties', 'attribute_changes'], hasJsonFilter: true);
    }

    /**
     * Rows that can belong to the person: their morph refs, their public ids
     * in an indexed ownership column. Imported rows use their original morph
     * ids and decoded properties, which may contain escaped JSON keys.
     *
     * @param  list<string>  $publicIds
     */
    private function candidateQuery(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
    ): Builder {
        $subjectIdColumn = Activity::idColumn('subject_id');
        $causerIdColumn = Activity::idColumn('causer_id');
        $query = $activityModel->getConnection()
            ->table($activityModel->getTable())
            ->select([
                'id', 'public_id', 'description', 'properties', 'attribute_changes', 'anonymised_at', 'retain_until',
                'subject_type', 'causer_type', $subjectIdColumn, $causerIdColumn,
                'actor_principal_public_id', 'owner_principal_public_id', 'subject_morph_uuid', 'causer_morph_uuid',
            ])
            ->where(function (Builder $query) use ($subject, $subjectIdColumn, $causerIdColumn, $publicIds): void {
                foreach ($subject->refs as $ref) {
                    $query
                        ->orWhere(fn (Builder $refQuery) => $refQuery->where('subject_type', $ref->type)->where($subjectIdColumn, $ref->id))
                        ->orWhere(fn (Builder $refQuery) => $refQuery->where('causer_type', $ref->type)->where($causerIdColumn, $ref->id));
                }

                if ($publicIds !== []) {
                    $query->orWhereIn('subject_morph_uuid', $publicIds)
                        ->orWhereIn('causer_morph_uuid', $publicIds)
                        ->orWhereIn('actor_principal_public_id', $publicIds)
                        ->orWhereIn('owner_principal_public_id', $publicIds)
                        ->orWhereIn('api_key_id', $publicIds)
                        ->orWhereIn('api_key_created_by', $publicIds)
                        ->orWhere(fn (Builder $historical) => $historical
                            ->whereIn('schema_version', [0, 1])
                            ->where(fn (Builder $ownership) => $ownership
                                ->whereIn(new LowercaseAuditColumnExpression($subjectIdColumn), $publicIds)
                                ->orWhereIn(new LowercaseAuditColumnExpression($causerIdColumn), $publicIds)
                                ->orWhereNotNull('properties')));
                }
            });

        if ($organisationId !== null) {
            $query->where('organisation_id', $organisationId);
        }

        return $query;
    }

    /**
     * Decide ownership of one candidate, scrub it, and write it unless this is
     * a dry run. Null means the row was skipped before it was counted.
     *
     * @param  list<string>  $publicIds
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     * @return array{anonymised: int, kept: int, subjectIds: int, causerIds: int, subjectMorphUuids: int, causerMorphUuids: int, actorPrincipalIds: int, ownerPrincipalIds: int}|null
     */
    private function scrubCandidate(
        Activity $activityModel,
        Builder $query,
        stdClass $scanned,
        ErasureSubjectData $subject,
        array $publicIds,
        array $personalKeys,
        array $identifiers,
        bool $isDryRun,
    ): ?array {
        $subjectIdColumn = Activity::idColumn('subject_id');
        $causerIdColumn = Activity::idColumn('causer_id');
        $ownership = self::rowOwnership($scanned, $subject, $publicIds, $subjectIdColumn, $causerIdColumn);

        if ($ownership === null) {
            return null;
        }

        $row = $scanned;

        if (! $isDryRun) {
            $row = (clone $query)->where('id', $scanned->id)->lockForUpdate()->first();

            if ($row === null) {
                return null;
            }

            $ownership = self::rowOwnership($row, $subject, $publicIds, $subjectIdColumn, $causerIdColumn);

            if ($ownership === null) {
                return null;
            }
        }

        [
            'hasSubjectRef' => $hasSubjectRef,
            'hasCauserRef' => $hasCauserRef,
            'hasCredential' => $hasCredential,
            'isOwnActivity' => $isOwnActivity,
            'isCauserOnly' => $isCauserOnly,
        ] = $ownership;
        $counts = [
            'anonymised' => 0,
            'kept' => 1,
            'subjectIds' => $hasSubjectRef ? 1 : 0,
            'causerIds' => $hasCauserRef ? 1 : 0,
            'subjectMorphUuids' => $hasSubjectRef && $row->subject_morph_uuid !== null ? 1 : 0,
            'causerMorphUuids' => $hasCauserRef && $row->causer_morph_uuid !== null ? 1 : 0,
            'actorPrincipalIds' => self::hasPublicId($row->actor_principal_public_id, $publicIds) ? 1 : 0,
            'ownerPrincipalIds' => self::hasPublicId($row->owner_principal_public_id, $publicIds) ? 1 : 0,
        ];

        // Legal hold: the evidence stays exactly as it is until the hold
        // passes. Read from the locked row, so a hold set meanwhile counts.
        if ($row->retain_until !== null && Carbon::parse(self::stringColumn($row, 'retain_until'), 'UTC')->isAfter(Carbon::now('UTC'))) {
            return $counts;
        }

        // A row the person only caused about another subject is evidence
        // about that subject: `properties` (the request's context) lose
        // every personal key; the subject's `attribute_changes` keep their
        // keys and only the person's identifiers (including encoded forms
        // and numeric phones) are replaced — never generic email/phone
        // patterns, which would wipe the other subject's contacts
        // (decision 2026-11-27).
        $propertyKeys = $isOwnActivity ? $personalKeys : [];

        // The request credential prefix names the actor. Scrub it when this
        // person caused the row or acted through their key — not when they
        // are only the subject and someone else's key is on the request.
        $hasOwnRequestContext = $hasCauserRef || $hasCredential;

        if ($hasOwnRequestContext) {
            $propertyKeys = [...$propertyKeys, 'apikeyprefix'];
        }

        // A complete foreign causer identifies whose request this was. With
        // no causer, scrub the context because it may belong to the subject.
        $hasForeignCauser = ! $hasOwnRequestContext && $row->causer_type !== null && $row->{$causerIdColumn} !== null;

        $properties = self::tryDecodeJsonColumn($row, 'properties');
        $updates = $this->rowUpdates(
            $row,
            $properties,
            $subject->tombstone,
            $propertyKeys,
            $isCauserOnly ? [] : $propertyKeys,
            $identifiers,
            shouldScrubPropertyPatterns: $isOwnActivity,
            shouldScrubChangePatterns: $isOwnActivity && ! $isCauserOnly,
            preservedPropertyKeys: $hasForeignCauser ? self::requestContextKeys() : [],
        );

        if ($updates === [] && $row->anonymised_at !== null) {
            return $counts;
        }

        if (! $isDryRun) {
            if (isset($updates['properties'])) {
                // The indexed copy must lose a credential identifier when its property is scrubbed.
                $updatedProperties = self::propertiesMap($updates['properties']);
                $updates['api_key_id'] = Activity::lookupUuid($updatedProperties['api_key_id'] ?? null);
                $updates['api_key_created_by'] = Activity::lookupUuid($updatedProperties['api_key_created_by'] ?? null);
            }

            $updates['anonymised_at'] = $activityModel->fromDateTime(Carbon::now('UTC'));
            // Crypto-shredding: without its salt the sealed personal digest
            // can no longer confirm a guess about the scrubbed values.
            $updates['personal_salt'] = null;
            $activityModel->getConnection()->table($activityModel->getTable())->where('id', $row->id)->update($updates);
        }

        $counts['anonymised'] = 1;

        return $counts;
    }

    /**
     * Whether this scanned row belongs to the erasure subject. Null means skip
     * without locking. Top-level credential/creator keys only.
     *
     * Erasure and AuditExporter share this one decision, so the rows a person
     * receives in full are exactly the rows erasure scrubs as theirs.
     * `isCauserOnly`: the person acted (as causer or through their API key —
     * the credential links them as actor, not as subject) on another subject.
     * Both morph columns must be present: a legacy type without an id is not
     * "another subject".
     *
     * @param  list<string>  $publicIds
     * @return array{hasSubjectRef: bool, hasCauserRef: bool, hasCredential: bool, hasActingPrincipal: bool, hasCreator: bool, isOwnActivity: bool, isCauserOnly: bool}|null
     *
     * @internal
     */
    public static function rowOwnership(
        stdClass $row,
        ErasureSubjectData $subject,
        array $publicIds,
        string $subjectIdColumn,
        string $causerIdColumn,
    ): ?array {
        $propertiesRaw = $row->properties === null ? null : self::stringColumn($row, 'properties');
        $hasSubjectRef = self::hasMorph($row->subject_type, $row->{$subjectIdColumn}, $subject, $publicIds);
        $hasCauserRef = self::hasMorph($row->causer_type, $row->{$causerIdColumn}, $subject, $publicIds);
        // Fleet runs verify exact ownership because a case-insensitive
        // collation can return broader morph matches.
        $hasMorph = $publicIds === [] || $hasSubjectRef || $hasCauserRef;
        $propertiesMap = self::propertiesMap($propertiesRaw);
        // A delegated row belongs to the principal it was done for: an agent
        // several people share acts for one owner at a time, so matching the
        // agent alone would hand one owner's row to another. Only a row with
        // no owner falls back to the acting principal. Acting through one's
        // principal counts as acting through a credential one holds.
        $ownerPrincipal = $row->owner_principal_public_id ?? null;
        $hasActingPrincipal = $ownerPrincipal !== null
            ? self::hasPublicId($ownerPrincipal, $publicIds)
            : self::hasPublicId($row->actor_principal_public_id ?? null, $publicIds);
        $hasCredential = self::hasPublicId($propertiesMap['api_key_id'] ?? null, $publicIds) || $hasActingPrincipal;
        $hasCreator = self::hasPublicId($propertiesMap['api_key_created_by'] ?? null, $publicIds);
        $isOwnActivity = $hasMorph || $hasCredential;

        if (! $isOwnActivity && ! $hasCreator) {
            return null;
        }

        $hasOtherSubject = $row->subject_type !== null && $row->{$subjectIdColumn} !== null;

        return [
            'hasSubjectRef' => $hasSubjectRef,
            'hasCauserRef' => $hasCauserRef,
            'hasCredential' => $hasCredential,
            'hasActingPrincipal' => $hasActingPrincipal,
            'hasCreator' => $hasCreator,
            'isOwnActivity' => $isOwnActivity,
            'isCauserOnly' => ! $hasSubjectRef && $hasOtherSubject && ($hasCauserRef || $hasCredential),
        ];
    }

    /** @param list<string> $publicIds */
    private static function hasMorph(mixed $type, mixed $id, ErasureSubjectData $subject, array $publicIds): bool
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
     * Top-level properties as a map. `\u0000` in keys is rewritten so PHP can
     * decode; `\uXXXX` in key names (e.g. `api\u005fkey_id`) becomes the real
     * key. Nested objects stay nested — callers must not walk them for
     * reserved attribution.
     *
     * @return array<string, mixed>
     */
    private static function propertiesMap(?string $raw): array
    {
        if ($raw === null) {
            return [];
        }

        $decoded = self::tryDecodeAssociativeMap($raw)
            ?? self::tryDecodeAssociativeMap(str_ireplace('\\u0000', '\\uFFFD', $raw));

        return $decoded ?? [];
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function tryDecodeAssociativeMap(string $raw): ?array
    {
        try {
            $decoded = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (! is_array($decoded)) {
            return null;
        }

        $map = [];

        foreach ($decoded as $key => $value) {
            if (is_string($key)) {
                $map[$key] = $value;
            }
        }

        return $map;
    }

    /**
     * Attribution alone can link somebody else's activity to a creator.
     * Scrub the supplied identifiers there without blanking the other
     * person's names, email addresses, IP address or user agent.
     *
     * @param  list<string>  $propertyKeys  scrubbed in `properties`, normalised (SecretAttributeFloorService::normalise())
     * @param  list<string>  $changeKeys  scrubbed in `attribute_changes`, normalised
     * @param  list<string>  $identifiers  longest first
     * @param  list<string>  $preservedPropertyKeys  normalised top-level properties belonging to another actor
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
        array $preservedPropertyKeys,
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
            $preservedPropertyKeys,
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
     * Scrub a JSON column without ever replacing it with `{}`. Unreadable
     * payloads are patched per string / personal-key value.
     *
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     * @param  list<string>  $preservedKeys  normalised top-level keys
     */
    private function scrubJsonColumn(
        stdClass $row,
        string $column,
        mixed $decoded,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
        array $preservedKeys = [],
    ): ?string {
        if ($row->{$column} === null) {
            return null;
        }

        $raw = self::stringColumn($row, $column);

        if ($decoded === null && $raw !== 'null') {
            return $this->scrubJsonRaw($raw, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns);
        }

        $isDirty = false;
        $scrubbed = $this->scrubValue($decoded, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns, $isDirty, $preservedKeys);

        if (! $isDirty) {
            return null;
        }

        try {
            return json_encode($scrubbed, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->scrubJsonRaw($raw, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns);
        }
    }

    /**
     * @param  list<string>  $personalKeys
     * @param  list<string>  $identifiers
     */
    private function scrubJsonRaw(
        string $raw,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
    ): ?string {
        $isDirty = false;
        $encodedTombstone = json_encode($tombstone, JSON_THROW_ON_ERROR);

        $patched = preg_replace_callback(
            // (*SKIP): a string that no colon follows is not a key, and no match can start inside it.
            '/('.self::JSON_STRING_PATTERN.')(*SKIP)(\s*:\s*)('.self::JSON_STRING_PATTERN.'|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/',
            function (array $match) use ($personalKeys, $encodedTombstone, &$isDirty): string {
                $key = json_decode($match[1]);

                if (! is_string($key) || ! in_array(SecretAttributeFloorService::normalise($key), $personalKeys, true)) {
                    return $match[0];
                }

                if ($match[3] === $encodedTombstone) {
                    return $match[0];
                }

                $isDirty = true;

                return $match[1].$match[2].$encodedTombstone;
            },
            $raw,
        ) ?? throw new RuntimeException('The stored JSON text could not be scrubbed.');

        $patched = preg_replace_callback(
            '/'.self::JSON_STRING_PATTERN.'/',
            function (array $match) use ($identifiers, $tombstone, $shouldScrubPatterns, $encodedTombstone, &$isDirty): string {
                $decoded = json_decode($match[0]);

                if (! is_string($decoded)) {
                    $isDirty = true;

                    return $encodedTombstone;
                }

                $scrubbed = $this->scrubText($decoded, $identifiers, $tombstone, $shouldScrubPatterns);

                if ($scrubbed === $decoded) {
                    return $match[0];
                }

                $isDirty = true;

                return json_encode($scrubbed, JSON_THROW_ON_ERROR);
            },
            $patched,
        ) ?? throw new RuntimeException('The stored JSON text could not be scrubbed.');

        return $isDirty ? $patched : null;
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
     * @param  list<string>  $preservedKeys  normalised keys of the root JSON object only
     */
    private function scrubValue(
        mixed $value,
        array $personalKeys,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns,
        bool &$isDirty,
        array $preservedKeys = [],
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

                if (in_array(SecretAttributeFloorService::normalise($keyName), $preservedKeys, true)) {
                    $scrubbed->{$keyName} = $nestedValue;

                    continue;
                }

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
        if (in_array(SecretAttributeFloorService::normalise($key), $personalKeys, true)) {
            if ($nestedValue !== $tombstone) {
                $isDirty = true;
            }

            return $tombstone;
        }

        return $this->scrubValue($nestedValue, $personalKeys, $identifiers, $tombstone, $shouldScrubPatterns, $isDirty);
    }

    /**
     * Decode escapes, NFC-normalise, remove exact identifier tokens in one
     * pass (mailboxes matched as a whole), then
     * optional generic patterns once. Fail closed when a second pass would
     * still change the value.
     *
     * @param  list<string>  $identifiers
     */
    private function scrubText(
        string $text,
        array $identifiers,
        string $tombstone,
        bool $shouldScrubPatterns = true,
    ): string {
        $canonicalIdentifiers = [];
        $literalIdentifiers = [];

        foreach ($identifiers as $identifier) {
            $decodedIdentifier = self::decodeEscapes($identifier);
            $identifierText = ErasureSubjectData::decodedOrLiteral($decodedIdentifier, $identifier);

            // Escape-like characters can be literal parts of a verified mailbox.
            if ($identifierText !== $decodedIdentifier) {
                $literalIdentifiers[] = self::nfc($identifierText);

                continue;
            }

            $canonicalIdentifiers[] = self::nfc($identifierText);
        }

        $forms = ErasureSubjectData::identifierForms([...$canonicalIdentifiers, ...$literalIdentifiers]);

        if ($literalIdentifiers !== []) {
            $text = self::applyIdentifierForms(self::nfc($text), ErasureSubjectData::identifierForms($literalIdentifiers), $tombstone);
        }

        $decoded = self::decodeEscapes($text);

        if ($decoded === null) {
            return $tombstone;
        }

        $working = self::nfc(ErasureSubjectData::decodedOrLiteral($decoded, $text));
        $working = self::applyIdentifierForms($working, $forms, $tombstone);

        if ($shouldScrubPatterns) {
            $working = self::scrubGenericPatterns($working, $tombstone);
        }

        $settled = self::applyIdentifierForms($working, $forms, $tombstone);

        if ($shouldScrubPatterns && self::scrubGenericPatterns($settled, $tombstone) !== $settled) {
            return $tombstone;
        }

        return $settled === $working ? $working : $tombstone;
    }

    /** Replace emails and phone-like sequences; ISO dates are kept. */
    private static function scrubGenericPatterns(string $text, string $tombstone): string
    {
        // Callback (not preg_replace replacement): the tombstone may contain `$1`.
        $text = preg_replace_callback(
            self::GENERIC_EMAIL_PATTERN,
            static fn (): string => $tombstone,
            $text,
        ) ?? throw new RuntimeException('Email addresses could not be scrubbed.');

        return preg_replace_callback(
            self::PHONE_PATTERN,
            function (array $match) use ($tombstone): string {
                if (preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $match[0])) {
                    return $match[0];
                }

                return $tombstone;
            },
            $text,
        ) ?? throw new RuntimeException('Phone numbers could not be scrubbed.');
    }

    /**
     * @param  list<string>  $forms
     */
    private static function applyIdentifierForms(string $text, array $forms, string $tombstone): string
    {
        /** @var array<int, string> $maskedMailboxes */
        $maskedMailboxes = [];
        $masked = preg_replace_callback(
            self::MAILBOX_PATTERN,
            function (array $match) use (&$maskedMailboxes): string {
                $index = count($maskedMailboxes);
                $maskedMailboxes[$index] = $match[0];

                return self::MAILBOX_MASK_PREFIX.$index."\x00";
            },
            $text,
        );

        if (! is_string($masked)) {
            return $tombstone;
        }

        foreach ($forms as $form) {
            $masked = preg_replace_callback(ErasureSubjectData::tokenPattern($form), static fn (): string => $tombstone, $masked) ?? $masked;
        }

        $restored = preg_replace_callback(
            '/'.preg_quote(self::MAILBOX_MASK_PREFIX, '/').'(\d+)\x00/',
            function (array $match) use ($maskedMailboxes, $forms, $tombstone): string {
                $mailbox = $maskedMailboxes[$match[1]] ?? $match[0];

                foreach ($forms as $form) {
                    if (str_contains($form, '@')) {
                        $mailbox = preg_replace_callback(ErasureSubjectData::tokenPattern($form), static fn (): string => $tombstone, $mailbox) ?? $mailbox;
                    }
                }

                return $mailbox;
            },
            $masked,
        );

        return is_string($restored) ? $restored : $tombstone;
    }

    /**
     * Decode `\uXXXX` (pairing UTF-16 surrogates) and `%XX`. Returns null when
     * a lone surrogate appears — caller fail-closes the value.
     */
    private static function decodeEscapes(string $text): ?string
    {
        $failed = false;

        $decoded = preg_replace_callback(
            '/\\\\u([dD][89aAbB][0-9a-fA-F]{2})\\\\u([dD][c-fC-F][0-9a-fA-F]{2})/',
            static fn (array $match): string => mb_chr(
                0x10000 + ((intval($match[1], 16) - 0xD800) << 10) + (intval($match[2], 16) - 0xDC00),
                'UTF-8',
            ) ?: "\u{FFFD}",
            $text,
        );

        if (! is_string($decoded)) {
            return null;
        }

        $decoded = preg_replace_callback(
            '/\\\\u([0-9a-fA-F]{4})/',
            static function (array $match) use (&$failed): string {
                // Every UTF-16 surrogate code unit (U+D800–U+DFFF) fails closed.
                // The previous class omitted U+DD00–U+DEFF (`[cfCF]` without d/e).
                if (preg_match('/^[dD][89aAbBc-fC-F][0-9a-fA-F]{2}$/', $match[1]) === 1) {
                    $failed = true;

                    return "\u{FFFD}";
                }

                return mb_chr(intval($match[1], 16), 'UTF-8') ?: "\u{FFFD}";
            },
            $decoded,
        );

        if ($failed || ! is_string($decoded)) {
            return null;
        }

        return rawurldecode($decoded);
    }

    private static function nfc(string $text): string
    {
        $normalised = \Normalizer::normalize($text, \Normalizer::FORM_C);

        if (! is_string($normalised)) {
            return $text;
        }

        return $normalised;
    }

    /**
     * @param  list<string>  $identifiers
     */
    private function isRemovableIdentityKey(string $key, array $identifiers): bool
    {
        foreach ($identifiers as $identifier) {
            if (self::isUuidLike($identifier) && ErasureSubjectData::sameToken($key, $identifier)) {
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
        foreach (ErasureSubjectData::identifierForms($identifiers) as $identifier) {
            if (ErasureSubjectData::sameToken($value, $identifier)) {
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
        return array_map(SecretAttributeFloorService::normalise(...), [
            ...self::builtInPersonalKeys(),
            ...AuditConfigService::personalKeys(config()),
        ]);
    }
}
