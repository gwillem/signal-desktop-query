# Pure-Go (non-cgo) sigq: specification

Status: scope B (no full-text search). Phases 1–4 done: pure Go is the default build; cgo + SQLCipher is opt-in (`-tags cgo_sqlcipher`).
This adds a second backend that needs no C toolchain and no system library, so `CGO_ENABLED=0 go build ./cmd/sigq`
gives one static binary per platform.

## 1. Facts checked on the real database (2026-12-07)

Signal Desktop 7.x on macOS, running; ~300 MB `db.sqlite`, ~100k messages, a few thousand conversations.

| Assumption | Result |
|---|---|
| SQLCipher 4 defaults: page 4096, reserve 80, HMAC-SHA512, PBKDF2-HMAC-SHA512 for the HMAC key | Confirmed (`PRAGMA cipher_settings` and an independent Go check) |
| HMAC over `data ‖ IV ‖ uint32_le(pgno)` | Confirmed: all ~80k pages pass with little-endian, page 1 fails with big-endian |
| Raw key `x'<64 hex>'`, salt = first 16 bytes of the file | Confirmed |
| Page 1 header after decryption | page size 4096, write/read version 2/2 (WAL), reserve 80, schema format 4, UTF-8 |
| `messages_fts` uses `signal_tokenizer` | Yes. Out of scope (scope B), see §8 |
| ncruces + `readervfs` + a decrypting `SizeReaderAt`, `CGO_ENABLED=0` | Works: ncruces v0.38.2 (SQLite 3.54.1, needs Go 1.26). `PRAGMA quick_check` = ok |
| WAL while Signal runs | Usually 0 bytes (804 samples over 3 min), but at other times one committed transaction (6 frames) stayed uncheckpointed for minutes while Signal was idle (checkpoint seq 3010). That last transaction is often the newest message, so the WAL must be replayed. |

Spike timings (pure Go, no page cache in the reader, M-series Mac):

| Query | pure Go | cgo |
|---|---|---|
| decrypt + HMAC every page (~300 MB) | 0.69 s | n/a |
| messages of one chat, last 7 days | 15 ms | ~6 ms |
| `body LIKE '%factuur%'` over all messages (full scan) | 231 ms | ~200 ms |

The full scan is as fast as cgo, so full-text search is not needed for speed at this database size.

## 2. Requirements

- **F1.** Same CLI and output as the cgo build for `chats`, `read`, `search` and `version`, with all options. Only `version` output may differ.
- **F2.** Uses the key from `internal/sigkey` (unchanged).
- **F3.** Sees every transaction Signal Desktop has committed at open time, including frames still in `db.sqlite-wal` (§5).
- **F4.** Never writes, locks or creates files in Signal's directory (no `-shm`, no checkpoints, no journal). The cgo backend does not meet this: with a WAL, SQLite opens (and if missing creates) `db.sqlite-shm` read-write and takes shm locks even with `mode=ro`; `readonly_shm=1` fails without an existing `-shm`, and `immutable=1` ignores the WAL. Accepted: since phase 4 cgo is opt-in (`-tags cgo_sqlcipher`), the default build meets F4.
- **N1.** `CGO_ENABLED=0 go build ./cmd/sigq` works for darwin/arm64, darwin/amd64 and linux/amd64.
- **N2.** On the real database: open + key < 50 ms, `read --chat X --since 7d` < 50 ms, full-history `search` < 1 s.
- **N3.** Every page's HMAC is checked in constant time. A failing page is an error, never returned data. There is no option to skip the check.
- **N4.** Crypto only from the Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha512`, `crypto/pbkdf2`).
- **N5.** The cgo backend stays available behind a build tag until phase 3 passes.

Out of scope: writing, re-keying, cipher settings other than SQLCipher 4 defaults, Windows, full-text search via `messages_fts`.

## 3. Packages and interfaces

```
internal/sqlcipher/   pure Go, no SQLite import. Page decryption + WAL replay.
internal/sqldb/       Open(path, key string, readOnly bool) (*sql.DB, error); Versions(*sql.DB) (sqlite, cipher string, err error)
  stamp.go            no build tag: Stamp/TakeStamp (§5); cmd/sigq uses it when NeedsStableRun (pure Go)
  sqldb_cgo.go        build tag: cgo_sqlcipher    (the original backend)
  sqldb_purego.go     build tag: !cgo_sqlcipher   (default: ncruces driver + readervfs + sqlcipher.Reader)
cmd/sigq/             buffers command output and retries on a changed Stamp (§5)
```

`internal/sqlcipher`:

```go
// Open reads the salt, derives the HMAC key and checks page 1. It reads
// path+"-wal" if present and serves its committed frames (§5). It never writes.
func Open(path string, key []byte) (*Reader, error)

// Reader serves the plaintext database with the committed WAL frames
// applied; SQLite never sees the -wal file itself. It implements ioutil.SizeReaderAt.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) // any offset and length; plaintext page 1 has bytes 18-19 = 1
func (r *Reader) Size() (int64, error)                    // dbPages * 4096 (§5)
func (r *Reader) Close() error

var ErrWrongKey = errors.New("wrong key or unsupported cipher settings") // page 1 HMAC fails at Open
type PageError struct{ Pgno uint32; Frame int }                         // HMAC failure on a later page or WAL frame (Frame = -1 for the main file)
```

`sqldb_purego.go`: `Open` calls `sqlcipher.Open`, registers the reader with `readervfs.Create(uniqueName, r)`, and opens
`file:<uniqueName>?vfs=reader` with the ncruces `driver` package. `readOnly=false` returns an error (the pure-Go backend
cannot write; `cmd/gen` keeps using cgo). `Versions` returns `cipher = "pure-go"`.

## 4. Page format (confirmed in §1)

- Salt: file bytes 0–15. HMAC key: `pbkdf2.Key(sha512.New, encKey, salt XOR 0x3a (each byte), 2, 32)`. AES key: the 32 raw key bytes.
- Page `n` (1-based) at file offset `(n-1)*4096`. Data: `[off : 4016]` with `off = 16` for page 1, else 0. IV: `[4016:4032]`. HMAC: `[4032:4096]`.
- Check: `HMAC-SHA512(hmacKey, data ‖ IV ‖ uint32_le(n))` equals the stored HMAC (`hmac.Equal`).
- Decrypt: AES-256-CBC with that IV, no padding.
- Plaintext page: page 1 = `"SQLite format 3\x00"` + decrypted data; other pages = decrypted data; then 80 zero bytes.
- In plaintext page 1, set bytes 18 and 19 to 1 (WAL → legacy), so SQLite never looks for `-wal` or `-shm`.
- At Open: page 1 must pass the HMAC check and decrypt to page size 4096 (bytes 16–17) and reserve 80 (byte 20). Otherwise `ErrWrongKey`.
- No page cache in the reader. SQLite's page cache (sigq sets `cache_size = -65536`) is enough, as the spike showed.

## 5. WAL replay and a running Signal

SQLCipher computes WAL frame checksums over the **encrypted** page, so a VFS that decrypts in `ReadAt` while SQLite
reads the WAL itself would fail the checksums and lose committed data. The reader applies the WAL itself and hides it
from SQLite (page 1 says "legacy", §4):

1. At Open, read `db.sqlite-wal` once (if it exists and is at least 32 bytes) to validate it; keep only the frame
   index, and read pages on demand. No size cap: SQLite does not shrink the WAL after a checkpoint, and reading stops
   at the first invalid frame. Header (big-endian): magic `0x377f0682` or `0x377f0683` (checksums little / big endian), version 3007000,
   page size (must be 4096), checkpoint seq, salt1, salt2, checksum-1, checksum-2. If the header checksum (over the
   first 24 bytes) fails, there is no valid WAL: use the main file only.
2. Frames: 24-byte header (pgno, nTruncate = db size in pages after a commit or 0, salt1, salt2, checksum-1,
   checksum-2) + 4096-byte encrypted page. A frame is valid if its salts equal the header's and the running checksum
   (SQLite's `walChecksumBytes`, seeded with the header checksum, over the frame header's first 8 bytes and then the
   encrypted page) matches. Stop at the first invalid frame.
3. Keep frames up to and including the last valid commit frame (`nTruncate > 0`). `map[pgno]frameOffset`, last frame
   wins, ignoring pgno > nTruncate. `dbPages = nTruncate` of that commit, else main file size / 4096.
4. `ReadAt` of page `n`: if `n` is in the map, decrypt that frame's page (HMAC with pgno `n`; failure →
   `*PageError{Pgno: n, Frame: i}`; also when the frame header no longer has pgno `n` and the header's salts, i.e. the
   WAL was restarted after Open), else read the main file. A page beyond the main file and not in the map is a
   `PageError`, never zeros.
5. Page 1 may come from the WAL too; the salt for key derivation always comes from the main file.

```go
// Stamp records size and mtime of path and path+"-wal".
type Stamp struct{ /* unexported */ }
func TakeStamp(path string) (Stamp, error)
func (s Stamp) Equal(o Stamp) bool
```

Consistency (`cmd/sigq`, pure-Go backend only; cgo gets a consistent snapshot from SQLite's WAL locks and runs once,
unbuffered): `TakeStamp` before Open and again after the command. If anything changed, discard the output and any error
and run the command again (at most 3 times), then fail with "kept changing" plus the last error. An error with
unchanged stamps (a `PageError` then means corruption) is reported at once. A checkpoint rewrites pages of `db.sqlite` in place, so pages read during one can
each pass the HMAC check and still not belong together; this check catches that. Commands buffer their output and
print only after the check passes. (`query` collects all rows before printing anyway, in both backends.)

## 6. Test fixtures and tests

Fixtures are made once with the cgo build (`cmd/gen`) and checked in under `internal/sqlcipher/testdata/` (key in a `.key` file next to each).

| Fixture | How |
|---|---|
| `plain.db` | `gen --messages 300 --convos 10`, checkpointed, no WAL |
| `wal-committed.db` + `-wal` | `gen --keep-wal`: `wal_autocheckpoint=0`, write more rows, copy both files while the connection is open |
| `wal-tail.db` + `-wal` | as above, plus an uncommitted transaction whose frames are already in the WAL when copied |
| stale WAL (built in the test) | `wal-committed.db-wal` with salt1 changed and the header checksum recomputed: frames carry the previous salts |

Tests that must exist and pass with `CGO_ENABLED=0` (written before the code, from this spec):

- **T1** `plain.db`: Open succeeds; plaintext page 1 starts with `SQLite format 3\0`, page size 4096, reserve 80, bytes 18–19 = 1; `Size` = file size.
- **T2** wrong key → `ErrWrongKey`; truncated file (< 4096 bytes) → error, no panic.
- **T3** flip one byte in page 1 → `ErrWrongKey`; flip one byte in page 5 → reading page 5 gives `*PageError{Pgno: 5, Frame: -1}`; flip one byte in the encrypted page of a committed WAL frame → that frame fails the WAL checksum, so replay stops before it (the commit is dropped, never wrong data). A frame that passes the WAL checksum but fails its HMAC (only possible if someone recomputes the checksums after damaging it; SQLite never writes one) gives `*PageError{Pgno, Frame}`.
- **T4** `ReadAt` with arbitrary offsets and lengths (0..100, 100..4196, across page boundaries) equals the same slice of the full plaintext.
- **T5** through `sqldb.Open` (purego): `PRAGMA integrity_check` = `ok`; row counts of `messages` and `conversations` equal the cgo backend's on the same fixture.
- **T6** WAL fixtures: `wal-committed` shows the rows written after the last checkpoint (same counts as the cgo backend); `wal-tail` does not show the uncommitted rows; `wal-stale` equals the main file alone; a WAL with a bad header checksum is ignored. `runStable`: a database whose stamp changes during a run → the command runs again.
- **T7** no file is created or changed in the fixture directory (compare names, sizes and mtimes before and after).
- **T8** fuzz `ReadAt` on random page bytes: no panic.
- **Parity** `just parity`: run a fixed list of 20 `sigq` commands with both binaries against a fixture made by `just testdata`, and `diff` the output. Must be empty.

## 7. Phases

Each phase is one PR. `just build` stays cgo until phase 4.

| # | Deliverable | Done when |
|---|---|---|
| 1 | `internal/sqlcipher` without WAL, `sqldb` split by build tag, stamps + retry in `cmd/sigq`, `just build-purego`, `just parity`, fixture `plain.db`. Interim: a non-empty WAL gives a stderr warning | T1–T5, T7, T8 pass with `CGO_ENABLED=0`; `just parity` empty on `just testdata` |
| 2 | WAL replay (§5), `gen --keep-wal`, WAL fixtures; remove the interim warning | T3 (WAL part) and T6 pass; `just parity` empty on a test DB with an open WAL |
| 3 | Real-database check | `just parity` on the real data dir, Signal running, 24 commands: empty diff, no HMAC errors, N2 timings met |
| 4 | Default switch | `just build` and `go install github.com/gwillem/sigq/cmd/sigq@latest` = pure Go; cgo behind `-tags cgo_sqlcipher`. No release binaries: users build with `go install` |

## 8. Later: full-text search

`messages_fts` (FTS5 with `signal_tokenizer`) would make search independent of database size. It needs a Go port of
the query path of [Signal-FTS5-Extension](https://github.com/signalapp/Signal-FTS5-Extension) (`src/lib.rs`): UAX #29
words, NFD, drop U+0300–U+036F, lowercase, plus URL splitting. Not done now: the full `LIKE` scan takes ~230 ms on a
~300 MB database, and a tokenizer that differs from Signal's in edge cases would silently miss results.

## 9. Risks

- **Signal changes cipher settings.** Open checks page 1 and fails with `ErrWrongKey`; the error text should name both causes.
- **Signal writes during a query** (see §5). A run takes milliseconds.
- **ncruces needs Go 1.26.** Pinned at v0.38.2.
- **Long messages** (> ~2 KB, full text in an encrypted attachment) stay out of scope, same as the cgo backend.
