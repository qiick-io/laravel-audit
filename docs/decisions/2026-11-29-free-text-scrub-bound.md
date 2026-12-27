# 2026-11-29: Bound free-text scrubbing in erasure

**Context.** Four review rounds on causer-only erasure showed that free-text
identifier heuristics (encoded forms, chaining, JSON fallbacks, mailbox
boundaries) have no natural end of edge cases. Each patch fixed one probe and
opened another.

**Decision** (coordinator, 2026-11-29). Bound the free-text path:

1. **Structured personal keys** (`ip`, `email`, `name`, … and
   `audit.personal_keys`) are scrubbed to the tombstone by key as before.
2. **Free-text values** (description and every JSON string leaf): decode
   JSON `\uXXXX` escapes (including UTF-16 surrogate pairs) and `%XX`,
   NFC-normalise, then remove **exact** identifier tokens with Unicode-aware
   whole-token boundaries (`\p{L}` so `éada@…` is not a match for
   `ada@…`). One pass only; replacements do not chain across tokens.
3. **Fail closed per value**, never per column: if a value cannot be decoded
   or canonicalised safely, that value alone becomes the tombstone. Never
   replace a whole JSON column with `{}`, and never throw inside the erasure
   transaction on stored data (odd keys, invalid UTF-8, lone surrogates).
4. **Generic email/phone patterns** run once after identifiers and must be
   idempotent: if a further pattern match would remain, the whole value
   becomes the tombstone.
5. Escaped identifiers such as `J\u00f6rg` are covered by decoding the value
   before matching, not by enumerating every escape form.
6. Every UTF-16 surrogate code unit (U+D800–U+DFFF) fails closed; empty
   canonical identifiers and zero-width token matches never hang the walker.
7. Credential rows are selected without JSON path operators (portable `LIKE`
   on the UUID) and ownership is confirmed on the raw JSON text, so odd keys
   such as `\u0000…` never abort the transaction or skip the row.
8. Unicode mailbox local-parts are matched as whole tokens after NFC (so
   `é.ada@…` is scrubbed when that exact address is an identifier).

**Tests.** `tests/Feature/CauserOnlyErasureTest.php`.

## Amendment on 2026-12-26

The caller supplies verified email addresses and recorded IP literals in
`identifiers`. The eraser uses those values and the person's public UUIDs
for whole-token matches within structurally linked rows. Any other non-empty
string in `identifiers` is ignored. Product fields that hold a person's name
or username are scrubbed through their personal keys.
