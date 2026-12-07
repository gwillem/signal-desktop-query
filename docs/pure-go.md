# Pure-Go (non-cgo) sigq: requirements and plan

Status: plan. The current build uses cgo + Homebrew's SQLCipher (`internal/sqldb`). This document describes a second
backend that needs no C toolchain and no system library, so `go build` (and `go install`) yields one static binary.

## 1. Why

- One binary per platform (`GOOS=darwin GOARCH=arm64 go build`), no `brew install sqlcipher`, no linker tricks.
- Cross-compiling and releasing (e.g. GoReleaser) becomes trivial.
- Signal's own full-text index (`messages_fts`) becomes usable without linking Rust: the tokenizer can be written in Go (see §6).

## 2. Requirements

### Functional
- F1. Same CLI and output as the cgo build (`chats`, `read`, `search`, `version`, `-json`, `-timing`). No user-visible difference apart from `version`.
- F2. Opens the Signal Desktop database read-only, with the key that `internal/sigkey` returns (unchanged).
- F3. Sees messages that are still only in the WAL (`db.sqlite-wal`), i.e. everything Signal Desktop has committed, while Signal is running.
- F4. Full-text search through Signal's `messages_fts` (FTS5, `signal_tokenizer`), with `LIKE` as a fallback.
- F5. Never writes to, locks or modifies Signal's files (no `-shm` writes, no checkpoints).

### Non-functional
- N1. `CGO_ENABLED=0 go build ./cmd/sigq` works on darwin/arm64, darwin/amd64 and linux/amd64.
- N2. Speed: `read -chat X -since 7d` < 50 ms; FTS search across all history < 300 ms; open + key < 50 ms (on an M-series Mac, 1 GB database).
- N3. Correctness: on the synthetic test DB and on a real DB, results match the cgo backend exactly (parity tests).
- N4. Security: the key and decrypted pages stay in memory only. Every page's HMAC is checked, and a page that fails is an error, never "best effort" data.
- N5. Crypto only from the Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha512`, `crypto/pbkdf2` (Go ≥ 1.24)).
- N6. The cgo backend stays available until the pure-Go backend has passed parity on real data.

### Out of scope
- Writing to the database, re-keying, SQLCipher 3 or other cipher settings than SQLCipher 4 defaults (Signal uses those).
- Windows (would need DPAPI in `sigkey`; possible later without cgo via `golang.org/x/sys/windows`).

## 3. Building blocks

| Need | Choice | Notes |
|---|---|---|
| SQLite without cgo | `github.com/ncruces/go-sqlite3` | SQLite compiled to Wasm and translated to Go. Current SQLite (STRICT, `->>`). Its `go.mod` requires **Go 1.26**. |
| Read-only DB from Go | `ncruces/go-sqlite3/vfs/readervfs` | Serves any `io.ReaderAt` (`ioutil.SizeReaderAt`) as an **immutable** database. No locks, no `-shm`, no journal. |
| SQLCipher decryption | own package `internal/sqlcipher` | ~300 lines: page decryption + WAL overlay, behind a `SizeReaderAt`. |
| FTS5 + custom tokenizer | `ncruces/go-sqlite3/ext/fts5` | `fts5.RegisterCustom(db, func(api){ api.CreateTokenizer("signal_tokenizer", …) })`. |
| Tokenizer pieces | `golang.org/x/text/unicode/norm` (NFD), `github.com/rivo/uniseg` (UAX #29 words) | Both pure Go. |

Rejected: `modernc.org/sqlite` (no hook for a decrypting VFS at page level, no custom FTS5 tokenizers from Go);
a writable custom VFS that decrypts in `ReadAt` (breaks WAL handling, see §5).

## 4. SQLCipher 4 page format (as Signal uses it)

Taken from `sqlcipher/src/sqlcipher.c` (SQLCipher 4.21) and Signal's key handling:

- Page size 4096. Reserve per page 80 bytes: IV (16) + HMAC-SHA512 (64).
- **Salt:** the first 16 bytes of the file (page 1, bytes 0–15).
- **Key:** Signal passes a raw key `x'<64 hex>'` → the 32 bytes are the AES-256 key directly (no PBKDF2 with 256,000 rounds).
- **HMAC key:** `PBKDF2-HMAC-SHA512(encKey, salt XOR 0x3a (every byte), 2 iterations, 32 bytes)`.
- **Per page** `n` (1-based), at file offset `(n-1)*4096`:
  - Data: `page[off : 4096-80]` with `off = 16` for page 1, else `0`.
  - IV: `page[4016 : 4032]`. HMAC: `page[4032 : 4096]`.
  - Check: `HMAC-SHA512(hmacKey, data ‖ IV ‖ uint32_le(n)) == HMAC`, compared in constant time.
  - Decrypt: AES-256-CBC(encKey, IV), no padding.
  - Plaintext page: for page 1, `"SQLite format 3\x00"` + decrypted data. Then the decrypted data, then 80 zero bytes (SQLite reads "reserved bytes per page = 80" from the header and ignores them).
- Verify at open: page 1 must pass the HMAC check, and its plaintext header must show page size 4096 and reserve 80.
  Otherwise: "wrong key or unsupported cipher settings".

## 5. WAL: why an overlay, and how

SQLCipher computes the WAL frame checksums over the **encrypted** page (in `wal.c`, `walEncodeFrame` runs after
`sqlcipherPagerCodec`). A VFS that decrypts in `ReadAt` would make SQLite's checksum check fail, and SQLite would
quietly ignore the WAL. Newer messages would be missing (violates F3).

So the reader builds a **snapshot** at open time and hides the WAL from SQLite:

1. Read `db.sqlite-wal` (if it exists and has frames). WAL header: 32 bytes (magic, version, page size, checkpoint seq, salt1, salt2, checksum).
2. Walk the frames (24-byte header + 4096-byte encrypted page). Check salt1/salt2 against the header and the
   cumulative checksum (computed over the encrypted bytes, byte order from the magic, as in SQLite).
   Stop at the first invalid frame.
3. Keep only frames up to and including the **last commit frame** (`nTruncate > 0`). Build `map[pgno]walOffset` (last frame wins) and `dbPages = nTruncate`.
4. `ReadAt(page n)`: if `n` is in the map, decrypt that frame's page (HMAC with pgno `n`). Otherwise read the page from `db.sqlite`.
   `Size()` = `dbPages * 4096` (or the file size if there is no WAL).
5. In the plaintext page 1, set the header's write/read version bytes (offsets 18–19) from 2 (WAL) to 1 (legacy). Then SQLite
   never looks for a WAL or `-shm` file, and readervfs's immutable mode stays consistent.

### Consistency with a running Signal
- Signal can write or checkpoint during a query. Mitigation: per run, record WAL size + salts + checkpoint seq at open.
  After the query, check again. If a checkpoint happened (salt or seq changed) or `db.sqlite` changed size, discard the
  results and run once more. HMAC failures on a page halfway through a query count as "changed" and also trigger one retry.
- A run is short (ms), so a retry is rare and cheap. After 3 failed attempts: clear error message.

## 6. Full-text search: `signal_tokenizer` in Go

Signal's tokenizer ([Signal-FTS5-Extension](https://github.com/signalapp/Signal-FTS5-Extension), `src/lib.rs`):
- Finds URLs (linkify) and splits them into scheme / userinfo / host / port / path. When **indexing**, it also emits host suffixes as synonyms. When **querying**, it emits the host as one token.
- Everything else: UAX #29 words (`unicode_word_indices`). Each word is normalized: NFD, drop U+0300–U+036F (combining diacritics), lowercase.

sigq only queries an index Signal built, so only the **query** path has to match exactly:
- Port `normalize_into` and word segmentation one-to-one (with `uniseg` and `norm.NFD`).
- Port URL splitting for query mode. A simple URL detector is enough at first (scheme or `www.`/domain heuristics).
  Document where it differs from linkify. The edge cases matter only when someone searches for a URL.
- Port the Rust test cases (`it_normalizes_segment`, `it_emits_segments`, `it_tokenizes_urls*`) as Go table tests.

Query: `SELECT m.… FROM messages_fts f JOIN messages m ON m.rowid = f.rowid WHERE messages_fts MATCH ? [AND m.conversationId = ?] [AND m.sent_at >= ?] ORDER BY m.sent_at DESC LIMIT ?`.
User input is turned into a safe FTS5 query: each term quoted, plus a prefix `*` on the last term, as Signal Desktop does.
Fallback to `LIKE` with `-like`, or when `messages_fts` is missing.

mattn/go-sqlite3 has no Go API for FTS5 tokenizers, so in the cgo build the same tokenizer would need C or the Rust
extension. That makes the tokenizer a reason to make pure Go the default eventually.

## 7. Performance

- The Wasm→Go SQLite is slower than native C, typically 1.5–3× on CPU-heavy work. Indexed queries touch few pages, so they stay in single-digit to low double-digit ms.
- Decryption: Go's AES and SHA-512 use hardware instructions on arm64/amd64. Expect several hundred MB/s to 1+ GB/s per core.
- Decrypted-page LRU cache inside the reader (e.g. 64 MB), so SQLite's own page cache and ours don't decrypt twice.
- A full-table `LIKE` scan will be slower than with cgo (estimate 3–8 s for 1 GB). That is acceptable only because FTS (§6) replaces it.
- Optional: `-no-hmac` debug flag to measure HMAC cost. **Never** the default (N4).

## 8. Code layout

```
internal/sigkey/          unchanged
internal/sqlcipher/       pure Go: Reader (SizeReaderAt) = page decryption + WAL snapshot; no SQLite import
internal/sqldb/           cgo backend (build tag: cgo && !purego) — current code
internal/sqldb_purego/    ncruces + readervfs + fts5 tokenizer (build tag: !cgo || purego)
internal/signaltok/       tokenizer (pure Go, shared by both backends where possible)
cmd/sigq/                 unchanged apart from the FTS search path
```

Both backends implement the same small interface: `Open(dataDir, key) (*sql.DB, error)` + `Versions`.
`just build` stays cgo. `just build-purego` = `CGO_ENABLED=0 go build -tags purego`.

## 9. Testing

- **Crypto tests** (`internal/sqlcipher`): make a small database with the cgo build and a known key (checked in under `testdata/`, a few pages).
  The pure-Go reader must pass the HMAC check on every page and decrypt page 1 to a header with `SQLite format 3`, page size 4096 and reserve 80.
  Through readervfs, `PRAGMA integrity_check` must return `ok` and the row counts must match. A wrong key must give the "wrong key" error.
- **WAL tests:** extend `cmd/gen` with `-keep-wal`: write messages with `wal_autocheckpoint=0` and copy `db.sqlite` +
  `-wal` while the connection is still open. Cases: no WAL, WAL with committed frames only, WAL with an uncommitted tail,
  WAL after a reset (old frames with stale salts).
- **Parity tests:** a fixed set of `read`/`search`/`chats` commands against the test DB with both backends. Output must be identical.
- **Tampering tests:** flip 1 byte in a page or in the WAL → clear error (or retry), never wrong data.
- **Fuzz:** `FuzzReadAt` on random page bytes (no panics). `FuzzTokenizer` against the Rust reference (optional: run the Rust crate's test binary on generated input and compare tokens).
- **Real DB:** checklist in §11, phase 4.

## 10. Phases

| # | Deliverable | Done when |
|---|---|---|
| 1 | `internal/sqlcipher.Reader` without WAL + `sqldb_purego` with readervfs | `CGO_ENABLED=0` binary reads the synthetic DB (after a checkpoint). Crypto golden tests green. Parity for `read`/`chats`. |
| 2 | WAL snapshot + retry on concurrent change | All WAL test cases green. Parity with the cgo backend on a DB with an open WAL. |
| 3 | `internal/signaltok` + FTS search path | Ported Rust tests green. `search` uses `messages_fts`. Tested on a plaintext test DB that ncruces builds with the Go tokenizer (an encrypted DB with an FTS index can't be generated without Signal's tokenizer in the cgo build). < 300 ms on 1 GB. |
| 4 | Real-DB validation (macOS) | Parity cgo ↔ pure Go on the real database, with Signal running, for 20+ commands. No HMAC errors. Timings meet N2. |
| 5 | Default switch + release | `just build` = pure Go. cgo backend behind a tag. GoReleaser (darwin arm64/amd64, linux amd64). |

## 11. Risks and open questions

- **Signal's cipher settings.** Assumed: SQLCipher 4 defaults (4096 / HMAC-SHA512 / reserve 80 / LE pgno). Check first on the real DB (phase 1 test: page 1 HMAC).
  If Signal changes them, the reader must read the settings from options or fail clearly.
- **Go 1.26 requirement** of current ncruces. Pin a release. Check that the local Go toolchain is new enough.
- **readervfs immutability.** SQLite trusts that the data does not change during a connection. The snapshot + retry (§5) covers that. A sigq run never keeps a connection open long.
- **Tokenizer drift.** If Signal changes its tokenizer (or its `linkify` behaviour), query tokens for URLs can differ. Word search depends only on NFD + diacritics + lowercase + UAX #29 (also versions of the Unicode tables: compare `uniseg`'s Unicode version with Rust's `unicode-segmentation`).
- **Long messages** (> ~2 KB, full text in an encrypted attachment) remain out of scope, same as the cgo backend.
- **WAL with a page size other than 4096** or a `-wal` larger than expected: read in streaming fashion, never assume the WAL fits a fixed budget, but cap it (e.g. 256 MB) with a clear error.
