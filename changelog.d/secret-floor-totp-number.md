### Security

- **Secret floor.** A `totp` that is a number, or that the model casts as an integer, is now stored as `[redacted]`. `1.0.0-rc.12` redacted it only as a string, so `withProperties(['totp' => 123456])` kept the code readable.
