<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use Illuminate\Database\QueryException;
use RuntimeException;
use SensitiveParameter;

/**
 * An audit database write failure with diagnostic codes safe to log.
 *
 * @api
 */
final class AuditWriteException extends RuntimeException
{
    /** @var array{sql_state: ?string, driver_error_code: int|string|null}|null */
    private ?array $databaseCodes = null;

    /** @internal Laravel's original exception contains the statement and bindings. */
    public static function fromQueryException(#[SensitiveParameter] QueryException $exception): self
    {
        $sqlState = $exception->errorInfo[0] ?? $exception->getCode();
        $driverErrorCode = $exception->errorInfo[1] ?? null;

        $failure = new self('The audit log could not write its database row.');
        $failure->databaseCodes = [
            'sql_state' => is_string($sqlState) && preg_match('/\A[0-9A-Z]{5}\z/', $sqlState) === 1 ? $sqlState : null,
            'driver_error_code' => is_int($driverErrorCode) || (is_string($driverErrorCode) && preg_match('/\A-?[0-9]+\z/', $driverErrorCode) === 1)
                ? $driverErrorCode : null,
        ];

        return $failure;
    }

    /**
     * Laravel includes this context in its exception logs.
     *
     * @return array{sql_state: ?string, driver_error_code: int|string|null}
     */
    public function context(): array
    {
        return $this->databaseCodes ?? ['sql_state' => null, 'driver_error_code' => null];
    }
}
