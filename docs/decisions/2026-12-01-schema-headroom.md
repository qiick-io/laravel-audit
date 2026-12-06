# 2026-12-01: Schema headroom on activity_log before the RC

**Context.** `activity_log` is the largest table of every product and is
frozen at 1.0. Three independent schema reviews (2026-12-01) agreed that a
few columns cost nothing now but would need an ALTER on that table later:
per-row retention, an algorithm tag on the hashes, a per-tenant chain, and
typed attribution for AI agents acting on behalf of a person.

The pre-RC follow-up refined the stored chain format and lookup columns.
See the [current reference schema](../reference-schema.md).

**Decision** (coordinator synthesis, 2026-12-01):

1. **`retain_until`** (nullable dateTime, UTC, indexed) is a legal hold. A
   hold only lengthens retention: the prune deletes a row only once its
   floor and its hold have passed. Erasure leaves a held row unchanged and
   counts it as kept (GDPR Art. 17(3)(e)). The package never sets it and
   clears a value set at write time; the product's hold process sets it on
   stored rows.
2. **Hashes** are string(255) and tagged
   `<algorithm>:<version>[:<key id>]:<hex>`. The RC defaults to
   `hmac-sha256:v1` with a key ID. The `sha256:v1` format requires explicit
   unkeyed mode. Unknown formats and unavailable verification keys fail
   closed.
3. **`chain_key`** (nullable string(64)) partitions the chain by
   organisation; null is the instance chain. A global chain would serialise
   every tenant's writes, and the nullable column keeps the global choice
   open without a migration.
4. **`actor_principal_public_id`** and **`owner_principal_public_id`**
   (nullable uuid, indexed) come only from the bound actor. Erasure and
   export match them by index: acting through a principal counts like acting
   through a key, owning the acting principal like having created the key.
   The UUIDs stay in cleartext as evidence, like the morph ids.

**Addendum** (coordinator, after review, 2026-12-01). The chain ships in the
RC with its writer and verifier, not as reserved columns:

5. Rows are written unsealed; the hourly `audit:seal` links rows older than
   five minutes in seal order, with an optimistic `content_hash IS NULL`
   update after a primary-key lock, so writes never wait on a chain lock and
   a concurrent seal never forks a chain.
6. Personal columns enter the chain only through `personal_digest`, a
   digest under a per-row random `personal_salt`. Erasure deletes the salt
   (the digest then confirms nothing) and records the scrubbed rows in an
   `audit` / `anonymised` row that the erasure transaction authenticates.
   This proof is available to verification before the next hourly seal.
7. `audit:verify` reports the first break per chain, accepts only the gaps
   the prune could have left, and warns about unsealed rows older than the
   seal interval. The unsealed window and the chain tail are documented
   limits; external checkpoints are the upgrade path.
8. A delegated row belongs to its owner: the acting principal matches only
   a row with no owner.

**Rejected.** A `hash_version` column (the tag carries it), a general
legal-hold state machine on rows, soft deletes, and a surface/channel column.
