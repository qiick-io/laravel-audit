<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use LogicException;

/**
 * Shares validation between Laravel boot and the operations that read these
 * settings, so a runtime config change goes through the same checks.
 *
 * @internal
 */
final class AuditConfigService
{
    public static function pruneTime(ConfigRepository $config): string
    {
        $time = $config->get('audit.prune.time');

        if (! is_string($time) || preg_match('/\A([01]\d|2[0-3]):[0-5]\d\z/', $time) !== 1) {
            throw new InvalidArgumentException('audit.prune.time must be a time of day as HH:MM.');
        }

        return $time;
    }

    /** @return list<string> */
    public static function personalKeys(ConfigRepository $config): array
    {
        $keys = $config->get('audit.personal_keys');

        if (! is_array($keys) || ! array_is_list($keys)) {
            throw new InvalidArgumentException('audit.personal_keys must be a list of property keys.');
        }

        foreach ($keys as $key) {
            if (! is_string($key)) {
                throw new InvalidArgumentException('audit.personal_keys must be a list of property keys.');
            }
        }

        return $keys;
    }

    /** @param 'subject_id'|'causer_id' $defaultColumn */
    public static function morphIdColumn(ConfigRepository $config, string $defaultColumn): string
    {
        $column = $config->get("audit.columns.{$defaultColumn}");

        if (! is_string($column) || trim($column) === '') {
            throw new InvalidArgumentException("audit.columns.{$defaultColumn} must name a column.");
        }

        return $column;
    }

    public static function erasureTombstone(ConfigRepository $config): string
    {
        $tombstone = $config->get('audit.erasure_tombstone');

        if (! is_string($tombstone)) {
            throw new LogicException('The audit erasure tombstone must be a string. Check audit.erasure_tombstone.');
        }

        if (trim($tombstone) === '') {
            throw new InvalidArgumentException('audit.erasure_tombstone must not be empty.');
        }

        return $tombstone;
    }
}
