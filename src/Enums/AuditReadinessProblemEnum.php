<?php

declare(strict_types=1);

namespace Qiick\Audit\Enums;

/**
 * Why audit:check or Audit::readiness() is not ready. Products branch on the
 * code, because the text of a problem can change in any release.
 *
 * @api
 */
enum AuditReadinessProblemEnum: string
{
    case InvalidConfiguration = 'invalid_configuration';
    case UnsafeLockStore = 'unsafe_lock_store';
    case LockStoreUnavailable = 'lock_store_unavailable';
    case DatabaseUnavailable = 'database_unavailable';
    case MissingColumns = 'missing_columns';
    case InvalidColumn = 'invalid_column';
    case MissingIndex = 'missing_index';
    case UnknownHashFormat = 'unknown_hash_format';
    case SchemaFixHint = 'schema_fix_hint';

    /** Whether pending migrations may still solve it, so an upgrade can check before it runs them. */
    public function isSchemaProblem(): bool
    {
        return in_array($this, [self::MissingColumns, self::InvalidColumn, self::MissingIndex, self::SchemaFixHint], true);
    }
}
