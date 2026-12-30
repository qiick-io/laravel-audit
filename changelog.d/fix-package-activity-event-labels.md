### Changed

- Document every activity log `event` value this package writes, including default `qiick/laravel-settings` operations (`created`, `updated`, `cleared`), and add an architecture test that keeps the inventory and `docs/public-api.md` in sync for adopters shipping `activity.events.*` labels in every locale.