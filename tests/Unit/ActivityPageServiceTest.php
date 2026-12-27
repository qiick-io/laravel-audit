<?php

declare(strict_types=1);

use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Qiick\Audit\Services\ActivityPageService;

it('sorts a filtered JSON column through a derived table on MySQL only', function (): void {
    $query = fn (string $connection) => (new $connection(fn () => throw new LogicException('No query runs.')))
        ->table('activity_log')->select('id')->whereNotNull('properties');

    expect(ActivityPageService::withoutJsonInSort($query(MySqlConnection::class))->orderBy('id')->toSql())
        ->toBe('select * from (select `id` from `activity_log` where `properties` is not null limit 9223372036854775807) as `entries` order by `id` asc')
        ->and(ActivityPageService::withoutJsonInSort($query(PostgresConnection::class))->toSql())
        ->toBe('select "id" from "activity_log" where "properties" is not null');
});

it('reads the sorted keys from the same server as the query', function (): void {
    $query = (new MySqlConnection(fn () => throw new LogicException('No query runs.')))->table('activity_log');

    expect(ActivityPageService::withoutJsonInSort(clone $query)->useWritePdo)->toBeFalse()
        ->and(ActivityPageService::withoutJsonInSort((clone $query)->useWritePdo())->useWritePdo)->toBeTrue();
});

it('sorts the keys of a page through the derived table only when a condition reads JSON', function (array $arguments, string $source): void {
    // SQLite runs the MySQL statements of a page.
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('create table activity_log (id integer primary key, properties text)');
    $pdo->exec("insert into activity_log values (2, '{}'), (1, '{}'), (3, null)");
    $connection = new MySqlConnection($pdo);
    $connection->enableQueryLog();
    $query = $connection->table('activity_log')->whereNotNull('properties');

    $rows = iterator_to_array(ActivityPageService::rows($query, ['properties'], 'id', ...$arguments), false);
    $pages = iterator_to_array(ActivityPageService::idPages($query, ['properties'], 'id', ...$arguments), false);
    $sorts = array_filter(array_column($connection->getQueryLog(), 'query'), fn (string $sql): bool => str_contains($sql, 'order by'));

    expect(array_column($rows, 'id'))->toBe([1, 2])
        ->and($pages)->toBe([[1, 2]])
        ->and($sorts)->toHaveCount(2)->each->toStartWith("select `id` from {$source}");
})->with([
    'JSON condition' => [[true], '(select `id` from `activity_log`'],
    'default' => [[], '`activity_log`'],
]);

it('reads the keys of many pages with one sorted statement and goes on after the last key', function (int $entries, int $expectedSorts): void {
    // On MySQL each sorted statement reads every remaining match, so one per page made a long scan quadratic.
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('create table activity_log (id integer primary key, properties text)');
    $pdo->exec("with recursive entries(id) as (select 1 union all select id + 1 from entries where id < {$entries}) insert into activity_log select id, '{}' from entries");
    $connection = new MySqlConnection($pdo);
    $connection->enableQueryLog();

    $pages = iterator_to_array(ActivityPageService::idPages($connection->table('activity_log')->whereNotNull('properties'), ['properties'], 'id', true), false);
    $sorts = array_filter(array_column($connection->getQueryLog(), 'query'), fn (string $sql): bool => str_contains($sql, 'order by'));

    expect(array_merge(...$pages))->toBe(range(1, $entries))
        ->and(max(array_map(count(...), $pages)))->toBe(ActivityPageService::maxRows())
        ->and($sorts)->toHaveCount($expectedSorts)
        ->and(ActivityPageService::maxKeysPerScan())->toBe(50000);
})->with([
    'a long history' => [2500, 1],
    'more keys than one statement reads' => [50001, 2],
]);
