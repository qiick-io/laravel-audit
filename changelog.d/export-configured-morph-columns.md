### Fixed

- **Export with renamed morph columns.** With `audit.columns` pointing at other columns, `AuditExporter::export()` now reads `subject_id` and `causer_id` of a person's own entries from the configured columns. It read the columns of those names, so the export held the values of the old columns, or nothing.
