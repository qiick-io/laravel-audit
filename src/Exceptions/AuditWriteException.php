<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use Illuminate\Database\DeadlockException;
use Illuminate\Database\DetectsConcurrencyErrors;
use PDOException;
use RuntimeException;
use SensitiveParameter;

/**
 * An audit database write failure with diagnostic codes safe to log.
 *
 * @api
 */
final class AuditWriteException extends RuntimeException
{
    use DetectsConcurrencyErrors;

    private const string MESSAGE = 'The audit log could not write its database row.';

    /**
     * Laravel tries a transaction again when the message of the exception names a deadlock. Ours
     * keeps those words ("deadlock detected") and nothing else of the driver's message.
     */
    private const string RETRYABLE_MESSAGE = 'The audit log could not write its database row: deadlock detected or lock wait timed out.';

    /** @var array{sql_state: ?string, driver_error_code: int|string|null}|null */
    private ?array $databaseCodes = null;

    /** @internal Laravel's original exception contains the statement and bindings. */
    public static function fromDatabaseException(#[SensitiveParameter] PDOException $exception): self
    {
        // Laravel wraps a deadlock in a nested transaction without its codes, but with the full message.
        if ($exception instanceof DeadlockException && $exception->getPrevious() instanceof PDOException) {
            $exception = $exception->getPrevious();
        }

        $sqlState = $exception->errorInfo[0] ?? $exception->getCode();
        $driverErrorCode = $exception->errorInfo[1] ?? null;

        $failure = new self(self::MESSAGE);

        if ($failure->causedByConcurrencyError($exception)) {
            $failure = new self(self::RETRYABLE_MESSAGE);
        }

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
