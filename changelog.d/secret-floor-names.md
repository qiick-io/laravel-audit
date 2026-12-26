### Security

- **Secret floor.** More names are redacted by default. One-time codes: `passcode`, `totp`, `otp_code`, `verification_code`, `security_code`, `backup_code`, `mfa_code`, `2fa_code`, `login_code`, `sms_code`, `one_time_code`. Keys: `encryption_key`, `decryption_key`, `access_key`, `license_key`, `licence_key`, `ssh_key`, `hmac_key`, `webhook_signing_key`, and `code_verifier`, `client_assertion`, `salt`. Card data: `card_number`, `card_cvc`, `card_cvv`, `cvv2`, `cvc`. A model that logged such an attribute stored its value in clear text unless the cast or `audit.sensitive_parts` covered it. The codes and card names are also redacted when the value is a number.

### Upgrade notes

- The values of these fields are now stored as `[redacted]`, also under names that only contain one of them (`totp` matches `tot_price`), and no setting takes a built-in name off the floor: see [UPGRADING](UPGRADING.md#from-100-rc11-to-100-rc12).
