# sigq

Fast, read-only, on-demand search in your local Signal Desktop database, meant to be called by Claude Code.
A Go rewrite of the read path of [Sealjay/mcp-signal](https://github.com/Sealjay/mcp-signal), which loads the
whole database into memory on every call. sigq runs targeted SQL against Signal's own indexes instead.

Pure Go: no cgo, no SQLCipher library. sigq decrypts SQLCipher 4 pages itself (`internal/sqlcipher`) and hands
the plaintext to SQLite compiled to WebAssembly ([ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3)).
It never writes to Signal's directory, not even a `-shm` file, and applies committed transactions that Signal still
holds in `db.sqlite-wal`. Tested on macOS against a real Signal Desktop database while Signal was running.

## Install

```sh
go install github.com/gwillem/sigq/cmd/sigq@latest   # needs Go 1.26
```

The first time it runs, macOS asks whether `sigq` may read the keychain item "Signal Safe Storage".
Choose "Always Allow". macOS ties that choice to the binary's signature, so after each reinstall it asks again.

## Development

```sh
brew install just
just            # -> bin/sigq (pure Go)
just test
just run chats --since 3d
```

The cgo backend (mattn/go-sqlite3 against Homebrew's SQLCipher) builds with `-tags cgo_sqlcipher`:
`brew install sqlcipher`, then `just build-cgo` / `just test-cgo`. It is the reference for `just parity`, which
runs 24 commands with both binaries and compares the output, and `cmd/gen` needs it to write test databases.

## Usage

```
sigq chats [filter] [--since 3d]                 # chats by last activity, newest first
sigq read   --chat "Groep X" --since 7d          # all messages in a period (oldest first)
sigq read   --chat "Groep X" --limit 100         # the 100 newest messages
sigq search "factuur" [--chat X] [--since 90d]   # newest 50 hits (--limit N for more)
sigq version                                     # sigq and SQLite versions
```

Times: `7d`, `12h`, `2w` or `2026-12-01`. Short forms: `-c` chat, `-s` since, `-u` until, `-n` limit.
Options for all commands: `--json` (`-j`), `--verbose` (`-v`, timings on stderr), `--dir`, `--password`.
`sigq <command> -h` shows all options. Long options take two dashes.
`--chat` takes an exact name or a unique part of one. If several chats match, sigq lists them.
Times shown and filtered are `sent_at`; Signal's `received_at` is a counter and is far off for older messages.

Environment: `SIGNAL_DATA_DIR` (default `~/Library/Application Support/Signal`, Linux `$XDG_CONFIG_HOME/Signal`); `SIGNAL_DB_KEY` (hex key, skips the keychain).

## Claude Code

Put `sigq` on your PATH and add to `~/.claude/CLAUDE.md`:

```
For Signal questions, use the `sigq` CLI (chats / read / search; see `sigq -h`).
Run `sigq chats <name>` first to find the right chat, then `sigq read --chat ... --since ...`.
```

## Measurements

On a real database (MacBook, pure Go): `read --chat X --since 7d` takes ~30 ms in total, most of it opening the database.
On a synthetic 1M-message database (2-vCPU Linux VM, cgo build):

| Query | Time |
|---|---|
| `read --chat X --since 7d` | ~6 ms |
| `search` across all chats, common word | ~30 ms |
| `search` across all chats, rare word, past year | ~0.6 s |
| `search` across all chats, rare word, all history (full scan of 1 GB) | ~2.8 s |

Within one chat, sigq uses Signal's `messages_conversation` index. Across all chats, it walks `messages_receipt`
(sent_at) newest-first and stops at `--limit`.

## How it works

- **Key:** `config.json` → `encryptedKey` (`v10` + AES-128-CBC, PBKDF2-SHA1(keychain password, "saltysalt", 1003)).
  The keychain password comes from `security find-generic-password -ws "Signal Safe Storage"`.
  See `internal/sigkey`. Linux (`v11`/libsecret, `v10`/"peanuts") is implemented but untested.
- **Decryption:** `internal/sqlcipher` checks each page's HMAC-SHA512 and decrypts it with AES-256-CBC, and applies
  the committed frames of `db.sqlite-wal`. SQLite sees an unencrypted database without a WAL. Design and tests:
  [docs/pure-go.md](docs/pure-go.md).
- **Consistency:** Signal may write while sigq reads. sigq compares size and mtime of `db.sqlite` and its WAL before
  and after a command and runs it again (at most 3 times) if they changed.

## Open points

1. **Full-text search over all history in under 1 s:** use Signal's own `messages_fts`. It needs a port of Signal's
   tokenizer ([Signal-FTS5-Extension](https://github.com/signalapp/Signal-FTS5-Extension)); see docs/pure-go.md §8.
2. Long messages (> ~2 KB) are cut off in `body`. The full text sits in an encrypted attachment and is not read yet.
3. Windows (DPAPI) is not supported. Linux key retrieval is implemented but untested.

## Test data

```sh
just testdata   # synthetic encrypted DB in testdata/Signal (~1 GB, ~30 s; needs sqlcipher)
just bench
```
