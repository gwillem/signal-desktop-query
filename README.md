# sigq

Fast, read-only, on-demand search in your local Signal Desktop database, meant to be called by Claude Code.
A Go rewrite of the read path of [Sealjay/mcp-signal](https://github.com/Sealjay/mcp-signal), which loads the
whole database into memory on every call. sigq runs targeted SQL against Signal's own indexes instead.

Status: prototype. Tested against a synthetic SQLCipher database (1M messages, 1.1 GB) that uses Signal Desktop's
tables, indexes, STRICT tables and `->>`. **Not yet tested against a real Signal Desktop database.**

## Build (macOS)

```sh
brew install sqlcipher just
just            # -> bin/sigq
just test
just run chats --since 3d
just install    # -> ~/bin/sigq
```

sigq is built with cgo against Homebrew's SQLCipher (mattn/go-sqlite3 with the `libsqlite3` tag).
At startup it checks that SQLCipher, not plain SQLite, is linked in, and that the SQLite version is at least 3.38.
`sigq version` prints both versions.

The first time it runs, macOS asks whether `sigq` may read the keychain item "Signal Safe Storage".
Choose "Always Allow".

## Usage

```
sigq chats [filter] [--since 3d]                 # chats by last activity, newest first
sigq read   --chat "Groep X" --since 7d          # all messages in a period (oldest first)
sigq read   --chat "Groep X" --limit 100         # the 100 newest messages
sigq search "factuur" [--chat X] [--since 90d]   # newest 50 hits (--limit N for more)
sigq version                                     # linked SQLite / SQLCipher versions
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

## Measurements (2-vCPU Linux cloud VM, SQLite 3.54.1 / SQLCipher 4.21.0)

| Query | Time |
|---|---|
| `read --chat X --since 7d` | ~6 ms |
| `search` across all chats, common word | ~30 ms |
| `search` across all chats, rare word, past year | ~0.6 s |
| `search` across all chats, rare word, all history (full scan of 1 GB) | ~2.8 s |

Opening the database and getting the key takes about 5 ms. Within one chat, sigq uses Signal's
`messages_conversation` index. Across all chats, it walks `messages_receipt` (sent_at) newest-first and stops at `--limit`.

## How it works

- **Key:** `config.json` → `encryptedKey` (`v10` + AES-128-CBC, PBKDF2-SHA1(keychain password, "saltysalt", 1003)).
  The keychain password comes from `security find-generic-password -ws "Signal Safe Storage"`.
  See `internal/sigkey`. Linux (`v11`/libsecret, `v10`/"peanuts") is implemented but untested.
- **Opening:** raw hex key (`x'…'`), so no PBKDF2 on open. The key is set through `sqlite3_auto_extension`,
  because mattn/go-sqlite3 runs schema-reading PRAGMAs before its ConnectHook (`internal/sqldb`).
- **Read-only:** `mode=ro` + `PRAGMA query_only`. Nothing is written to disk.

## Open points

1. **Test on a real database.** Especially reading while Signal Desktop is running (WAL).
2. **Full-text search over all history in under 1 s:** use Signal's own `messages_fts`. It needs Signal's tokenizer
   ([Signal-FTS5-Extension](https://github.com/signalapp/Signal-FTS5-Extension), Rust), linked in through cgo.
3. Long messages (> ~2 KB) are cut off in `body`. The full text sits in an encrypted attachment and is not read yet.
4. Windows (DPAPI) is not supported.
5. Pure-Go build without cgo: see [docs/pure-go.md](docs/pure-go.md) for requirements and plan.

## Test data

```sh
just testdata   # synthetic encrypted DB in testdata/Signal (~1 GB, ~30 s)
just bench
```
