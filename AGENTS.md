# sigq

- Default build is pure Go (`just build`, `just test`, `go install`). cgo/SQLCipher backend: `-tags cgo_sqlcipher` via `just build-cgo` / `just test-cgo` (flags live in the justfile); cmd/gen is cgo-only. Lint both: `golangci-lint run ./...` and with `--build-tags cgo_sqlcipher,libsqlite3,sqlite_fts5`.
- CGO_LDFLAGS is repeated per cgo package (mattn/go-sqlite3 + internal/sqldb): keep `-l`/`-rpath` out of it, else ld warns about duplicates. rpath goes via `-ldflags -extldflags`.
- Signal `messages.received_at` is a counter, not a time (old rows have tiny values). Show and filter on `sent_at` (also within one chat); use `conversations.active_at` for chat activity.
- CLI uses go-flags: long options take `--` only (`-since` parses as `-s ince`).
- Two backends in internal/sqldb: `sqldb_purego.go` (default, `!cgo_sqlcipher`: ncruces + readervfs over internal/sqlcipher.Reader) and `sqldb_cgo.go` (`cgo_sqlcipher`). Compare with `just parity [dir] [password]` (bin/sigq-cgo vs bin/sigq).
- Signal leaves committed transactions in `db.sqlite-wal` for minutes when idle: the pure-Go reader must replay the WAL (docs/pure-go.md §5).
- cmd/sigq writes command output via the `stdout`/`stderr` vars, never os.Stdout directly: in pure Go (`sqldb.NeedsStableRun`) runStable buffers and retries when the DB changes mid-run. cgo runs once, unbuffered (SQLite WAL locks give a snapshot); in runStable, cgo could fail ("kept changing") while Signal writes.
- Key is fetched once per process (`dbKey`): each keychain lookup can prompt.
- cgo backend opens/creates `db.sqlite-shm` read-write even with `mode=ro` (spec F4); only the pure-Go backend leaves Signal's files alone.
