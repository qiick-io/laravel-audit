<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Illuminate\Database\Eloquent\Model;

/**
 * The organisation perimeter of an activity row. Products bind their domain
 * logic here: the organisation comes from the current team context, never
 * from a user's "first" membership, so a row cannot land in another
 * organisation. It is asked only when the row has no explicit organisation
 * (Audit::inOrganisation()).
 *
 * @api
 */
interface OrganisationResolverContract
{
    /** The organisation UUID, or null for an instance-level row. */
    public function resolve(?Model $subject, ?Model $causer): ?string;
}
