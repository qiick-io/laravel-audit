# 2026-12-03: batch_uuid reserved null-only and hash chain format frozen at 1.0

Team Leader bot, 2026-12-03, pre-RC re-audit follow-up on `laravel-audit` `develop` (`5ff8bda`).

See the [current reference schema](../reference-schema.md#hash-chain) for
the widths and optional key ID approved in the subsequent pre-RC review.

| Item | Decision | Why |
| --- | --- | --- |
| `batch_uuid` | Stays null-only at `1.0.0`; batch semantics (issue #34) ship later without a schema change. The column and its index already exist (`create_activity_log_table.php`, header `:28`, column `:94`) and remain nullable, never mass-assigned, holding no personal data. | Freezing an unused public column is cheap space; adding batch semantics later is additive, so no migration and no forward-only break are needed. |
| `content_hash` / `previous_hash` format | `hmac-sha256:v1:<key id>:<hex>` in `string(255)` by default. `sha256:v1:<hex>` is available with explicit opt-out. After the freeze, add formats without changing existing tag semantics. | Verification can require the correct signing key family and select a previous key by ID after rotation. |

Before the RC, the default moved to HMAC-SHA-256 with a dedicated key or a
key derived from `APP_KEY` through HKDF-SHA-256 and the fixed context
`qiick/laravel-audit/chain/v1`. Derived deployments use `APP_PREVIOUS_KEYS`
for rotation. Dedicated deployments configure their own list of previous
keys. The erasure transaction authenticates each proof before the seal so
verification can use it immediately. See the [beta transition](../../UPGRADING.md#transition-to-keyed-audit-chains).
