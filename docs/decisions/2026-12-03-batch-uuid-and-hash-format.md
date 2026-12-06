# 2026-12-03: batch_uuid reserved null-only and hash chain format frozen at 1.0

Team Leader bot, 2026-12-03, pre-RC re-audit follow-up on `laravel-audit` `develop` (`5ff8bda`).

See the [current reference schema](../reference-schema.md#hash-chain) for
the widths and optional key ID approved in the subsequent pre-RC review.

| Item | Decision | Why |
| --- | --- | --- |
| `batch_uuid` | Stays null-only at `1.0.0`; batch semantics (issue #34) ship later without a schema change. The column and its index already exist (`create_activity_log_table.php`, header `:28`, column `:94`) and remain nullable, never mass-assigned, holding no personal data. | Freezing an unused public column is cheap space; adding batch semantics later is additive, so no migration and no forward-only break are needed. |
| `content_hash` / `previous_hash` format | `sha256:v1:<hex>` in `string(160)`, written by `audit:seal`; `ActivityHashFormatEnum` cases are immutable forensic formats. New formats are only added, never changed or removed. | Seal/verify make the chain forensic evidence; changing a case backing value or tag would break verification of existing chains. `audit:check` refuses to deploy a release that does not know a stored tag. |
