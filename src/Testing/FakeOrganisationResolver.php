<?php

declare(strict_types=1);

namespace Qiick\Audit\Testing;

use Illuminate\Database\Eloquent\Model;
use Qiick\Audit\Contracts\OrganisationResolverContract;

/**
 * Returns a configured organisation and records which models the logger used.
 *
 * @api
 */
final class FakeOrganisationResolver implements OrganisationResolverContract
{
    /** @var list<array{?Model, ?Model}> */
    public array $calls = [];

    public function __construct(private readonly ?string $organisationId = null) {}

    public function resolve(?Model $subject, ?Model $causer): ?string
    {
        $this->calls[] = [$subject, $causer];

        return $this->organisationId;
    }
}
