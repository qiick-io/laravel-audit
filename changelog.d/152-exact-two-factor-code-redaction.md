### Security

- **Secret floor.** `two_factor_code`, `recovery_code` and `recovery_codes` are now redacted even when passed as numbers or cast as integers. A flag named exactly `totp` is redacted too; name it `totp_enabled` to keep it readable.
