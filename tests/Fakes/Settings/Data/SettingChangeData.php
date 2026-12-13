<?php

declare(strict_types=1);

namespace Qiick\Settings\Data;

/** Test double of laravel-settings `src/Data/SettingChangeData.php` (same shape). */
final readonly class SettingChangeData
{
    public const string CREATED = 'created';

    public const string UPDATED = 'updated';

    public const string CLEARED = 'cleared';

    public const string REDACTED = '[redacted]';

    public function __construct(
        public string $scope,
        public string $scopeId,
        public ?string $organisationId,
        public string $group,
        public string $key,
        public string $operation,
        public mixed $oldValue,
        public mixed $newValue,
        public bool $isSecret,
        public int $revision,
        public ?string $actorPublicId,
    ) {}
}
