<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Closure;
use Illuminate\Database\DatabaseTransactionRecord;
use Illuminate\Database\DatabaseTransactionsManager;
use Illuminate\Database\Eloquent\Model;
use PDOException;
use Qiick\Audit\Exceptions\AuditWriteException;
use Qiick\Audit\Models\Activity;
use Spatie\Activitylog\Support\ActivityBuffer;

/**
 * Applies the same error boundary to deferred writes as to direct appends, and
 * ties them to the transaction of the activity connection in the same way: an
 * entry logged in a transaction that rolls back is dropped, so a retry does not
 * write it twice, and one that a rolled-back flush had written waits again.
 *
 * @internal
 */
final class ActivityBufferService extends ActivityBuffer
{
    private ?int $lastKey = null;

    /** @var array<int, int> */
    private array $rolledBackKeys = [];

    public function add(Model $activity): void
    {
        $key = ++$this->lastKey;
        $this->pending[$key] = $this->prepareForInsert($activity);

        // A rolled-back flush may put the entry back before or after this runs.
        $this->onRollback(function () use ($key): void {
            unset($this->pending[$key]);
            $this->rolledBackKeys[$key] = $key;
        });
    }

    public function flush(): void
    {
        $entries = $this->pending;

        try {
            parent::flush();
        } catch (PDOException $exception) {
            throw AuditWriteException::fromDatabaseException($exception);
        }

        $this->onRollback(function () use ($entries): void {
            // What outlives the rollback was logged before the transaction, so before anything that waits now.
            $this->pending = array_diff_key($entries, $this->rolledBackKeys) + $this->pending;
        });
    }

    /** @param Closure(): void $callback safe to run more than once */
    private function onRollback(Closure $callback): void
    {
        /** @var DatabaseTransactionsManager $transactions */
        $transactions = app('db.transactions');
        $connectionName = Activity::newConfiguredModel()->getConnection()->getName();

        // Connection::afterRollBack() would take the newest transaction, which may belong to another connection.
        $transaction = $transactions->getPendingTransactions()
            ->last(fn (DatabaseTransactionRecord $transaction): bool => $transaction->connection === $connectionName);

        // Laravel 12 does not tell a committed savepoint that a savepoint around it rolled back.
        while ($transaction instanceof DatabaseTransactionRecord) {
            $transaction->addCallbackForRollback($callback);
            $transaction = $transaction->parent;
        }
    }
}
