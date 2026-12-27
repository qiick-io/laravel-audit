# 0005 Causer-only erasure preserves other subjects

## Status

Accepted

## Date

2026-11-27

## Context

When a person only caused a change to another subject, scrubbing every personal-looking key from `attribute_changes` deleted the other subject's evidence (for example a project name).

## Decision

If the erased person is only the causer and the row has another subject, request `properties` still lose personal keys, but the subject's `attribute_changes` keep their keys except for the erased person's own identifiers. Personal-key scrubbing applies in full when the person is the subject, or when there is no other subject. Rows linked only by `api_key_id` with another subject follow the causer-only rule.

## Alternatives considered

- Scrub every personal key in every linked row: rejected; it destroys another subject's attributes.
- Apply generic email or phone regexes inside the other subject's attributes: rejected; that would wipe the other subject's contacts.

## Consequences

Erasure tests cover causer-only rows. Products can keep meaningful subject history after an actor is erased.

Free text on linked rows uses the person's public UUIDs, verified email
addresses and recorded IP literals as search keys. Erase names and usernames
through personal fields under the ownership rules above. The
[erasure guide](../../README.md#erasure-perimeter-and-caller-duties) describes
the current contract.

## Links

- Related: [0006 Standard eraser after conformance pins the shape](0006-standard-eraser-after-conformance-pins-the-shape.md)
