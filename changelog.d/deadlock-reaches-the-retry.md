### Fixed

- **Deadlock on the activity log.** `DB::transaction()` with `attempts` tries again when the deadlock or lock wait timeout happens on the insert of an activity entry. `AuditWriteException` hid it from Laravel, so the whole change failed. The exception still leaves out SQL, bindings and the driver's message.
