<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Database\QueryException;
use Qiick\Audit\Exceptions\AuditWriteException;
use Spatie\Activitylog\Support\ActivityBuffer;

/**
 * Applies the same error boundary to deferred writes as to direct appends.
 *
 * @internal
 */
final class ActivityBufferService extends ActivityBuffer
{
    public function flush(): void
    {
        try {
            parent::flush();
        } catch (QueryException) {
            // Laravel includes bound values in query exceptions. Leave the cause detached.
            throw new AuditWriteException('The audit log could not write its database row.');
        }
    }
}
