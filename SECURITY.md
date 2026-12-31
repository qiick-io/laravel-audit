# Security Policy

## Supported versions

| Version | Security fixes | Supported until |
| --- | --- | --- |
| `1.x` (from `1.0.0`) | Yes, as a patch release | 6 months after the next major version ships |
| Latest `1.0.0` pre-release | Fixed in the next release candidate or in `1.0.0` (not a supported line) | none |
| `0.1.0-beta.*`, untagged `develop` | No: upgrade to the latest release candidate | ended |

> **Maintainers:** When a new major ships, add a row for the previous one with "Yes, security fixes only" and its end date (`YYYY-MM-DD`).

One major line supports several Laravel versions for as long as that is easy:
today Laravel 12 and 13. Laravel 14 is added in a minor release when it ships.
When keeping the oldest Laravel version becomes a burden, a new major version
requires a newer one. There are never two full lines.

The current major version gets every fix. When the next one ships, the
previous major version gets security fixes only, for 6 months and never past
the end of
[security support](https://laravel.com/docs/releases#support-policy) of the
newest Laravel version it supports. The table then gives that end as a
calendar date, which is never moved to an earlier day.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting
("Report a vulnerability" on the Security tab of
`qiick-io/laravel-audit`). We aim to acknowledge reports within 72 hours.

This package writes the security event log shared by every qiick product and
holds personal data. Reports about secrets or personal data reaching the log,
forged attribution (`api_key_id`, `ip`, `actor_kind`), rows stamped with or
visible to another organisation, erasure that misses rows or deletes evidence,
retention that purges early or never, or a log that can be turned off are
treated as critical.

Coordinate disclosure with `qiick/laravel-access` and `qiick/laravel-api-keys`
when a finding spans packages.

## Security updates

A fix ships free of charge as a separate security release: a patch on every
supported line, never bundled with new features, with a **Security** entry in
the changelog. Every fix is published in a GitHub security advisory with a CVE
ID, requested from GitHub before the advisory is published, so the GitHub
Advisory Database, Dependabot and `composer audit` tell operators. Watch this
repository's releases and security advisories to hear of a fix the day it
ships. A finding that spans several qiick repositories is coordinated in each
one's advisory; a flaw in a shared package keeps one CVE that lists every
affected package.

Every release attaches a CycloneDX SBOM and a source archive with build
provenance, verifiable with `gh attestation verify`.

## Trusted release path

The maintainer signs release tags on `main`. GitHub verifies the tag before
attesting the source archive and software bill of materials.
