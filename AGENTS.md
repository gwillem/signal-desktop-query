# sigq

- Build/test only via `just build` / `just test` (cgo + SQLCipher flags live in the justfile).
- CGO_LDFLAGS is repeated per cgo package (mattn/go-sqlite3 + internal/sqldb): keep `-l`/`-rpath` out of it, else ld warns about duplicates. rpath goes via `-ldflags -extldflags`.
- Signal `messages.received_at` is a counter, not a time (old rows have tiny values). Show and filter on `sent_at` (also within one chat); use `conversations.active_at` for chat activity.
- CLI uses go-flags: long options take `--` only (`-since` parses as `-s ince`).
