---
name: qiick-audit-add-model-logging
description: Add audit logging to an Eloquent model with Qiick Laravel Audit.
---

# Add audit logging to an Eloquent model

1. Add `\Qiick\Audit\Concerns\LogsActivityTrait` to the model. If you need a custom log name or additional exclusions, define `getActivitylogOptions()` and start with `$this->auditActivityLogOptions()`.
2. Choose the fields that belong in the audit trail and exclude unnecessary fields. Keep secrets out of descriptions even when model properties are redacted.
3. Use verified application context for attribution. For an explicitly logged organisation event, use `activity()->tap(\Qiick\Audit\Audit::inOrganisation($organisationUuid))` before logging.
4. Test a normal change, a secret change that stores `[redacted]`, and a business transaction that rolls back without committing an activity row.
