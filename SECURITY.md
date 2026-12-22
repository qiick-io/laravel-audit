# Security Policy

## Supported versions

| Version | Security fixes | Supported until |
| --- | --- | --- |
| `1.x` (from `1.0.0`) | Yes, as a patch release | Set at the `1.0.0` release |
| Latest `1.0.0-rc.*` (now `1.0.0-rc.5`) | Fixed in the next release candidate or in `1.0.0` (not a supported line) | none |
| `0.1.0-beta.*`, untagged `develop` | No: upgrade to the latest release candidate | ended |

The first supported line is `1.x`. Its end date (`YYYY-MM-DD`) is set when
`1.0.0` ships, at least five years later, and is never shortened (Cyber
Resilience Act Art. 13(8)).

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
