### Security

- **Secret floor.** More names are redacted by default: a name that contains `passcode`, `totp`, `otp_code`, `verification_code`, `security_code`, `backup_code`, `encryption_key`, `access_key`, `license_key`, `licence_key`, `ssh_key`, `hmac_key`, `code_verifier`, `client_assertion` or `card_number`, in any spelling, and the exact names `cvc` and `salt`. A model that logged such an attribute stored its value in clear text unless the cast or `audit.sensitive_parts` covered it.

### Upgrade notes

- The values of these fields are now stored as `[redacted]`, and no setting takes a built-in name off the floor: see [UPGRADING](UPGRADING.md#from-100-rc11-to-100-rc12).
