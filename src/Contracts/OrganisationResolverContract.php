<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Illuminate\Database\Eloquent\Model;

/**
 * The organisation perimeter of an activity row (design §4). Products bind their domain
 * logic here: the organisation comes from the current team context, never from
 * a user's "first" membership. It is asked only when the row has no explicit
 * organisation.
 *
 * @api
 */
interface OrganisationResolverContract
{
    /** The organisation UUID, or null for an instance-level row. */
    public function resolve(?Model $subject, ?Model $causer): ?string;
}
