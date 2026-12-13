# Security Policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest `1.0.0-rc.*` | Yes, in the next release candidate or stable release. |
| `0.1.0-beta.*` | Upgrade to the latest release candidate for fixes. |
| Untagged `develop` | Best effort; never a production dependency. |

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

Security fixes are listed in the changelog under **Security**. Every published
security advisory carries a CVE ID.

## Trusted release path

The maintainer signs release tags on `main`. GitHub verifies the tag before
attesting the source archive and software bill of materials.
