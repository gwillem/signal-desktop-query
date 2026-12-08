# sigq is pure Go by default (`just`, `go install`). The cgo backend, linked
# against a system SQLCipher, builds with -tags cgo_sqlcipher; it is the
# reference for `just parity`, and cmd/gen needs it to write test databases.
#   macOS: brew install sqlcipher && just build-cgo
#   Linux: just sqlcipher=/prefix build-cgo   (needs lib/libsqlcipher.so and include/sqlcipher/sqlite3.h)
#
# mattn/go-sqlite3's libsqlite3 tag always adds -lsqlite3. To make sure every
# SQLite symbol comes from SQLCipher, .build/lib holds a libsqlite3 symlink to
# libsqlcipher and is searched first. sigq also checks at runtime
# (PRAGMA cipher_version) that SQLCipher is really linked in.

sqlcipher := `brew --prefix sqlcipher 2>/dev/null || true`
libext    := if os() == "macos" { "dylib" } else { "so" }
linkdir   := justfile_directory() / ".build/lib"
tags      := "cgo_sqlcipher libsqlite3 sqlite_fts5"

export CGO_ENABLED := "1"
export CGO_CFLAGS  := "-DSQLITE_HAS_CODEC -I" + sqlcipher + "/include/sqlcipher -I" + sqlcipher + "/include"
# No -lsqlcipher or -rpath here: cgo repeats CGO_LDFLAGS for every cgo package,
# so ld warns about duplicates. internal/sqldb links sqlcipher; rpath goes via -extldflags.
export CGO_LDFLAGS := "-L" + linkdir + " -L" + sqlcipher + "/lib"
ldflags   := "-extldflags=-Wl,-rpath," + sqlcipher + "/lib"

# Build bin/sigq (pure Go, no SQLCipher needed)
build: deps
    CGO_ENABLED=0 go build -o bin/sigq ./cmd/sigq

# Build bin/sigq-cgo against SQLCipher
build-cgo: check-sqlcipher deps
    go build -tags "{{tags}}" -ldflags "{{ldflags}}" -o bin/sigq-cgo ./cmd/sigq

# Compare cgo and pure-Go output on the same database. Real DB: just parity "$HOME/Library/Application Support/Signal" ""
parity dir="testdata/Signal" password="test-keychain-password": build build-cgo
    #!/usr/bin/env bash
    set -uo pipefail
    dir="{{dir}}"; pw="{{password}}"
    out=$(mktemp -d)
    # Chat names: from the DB itself, so the list works on real data too.
    chats=()
    while IFS= read -r c; do chats+=("$c"); done < <(./bin/sigq-cgo --dir "$dir" --password "$pw" chats -n 3 | cut -f3)
    [ ${#chats[@]} -gt 0 ] || { echo "no chats found in $dir"; exit 1; }
    cmds=(
      "chats" "chats -n 20" "chats --since 2w" "chats --until 2025-01-01 -n 50" "chats a"
      "search de" "search de -n 500" "search factuur --since 52w" "search xyzzy" "search de --until 2025-06-01 -n 100"
      "--json search de -n 20" "--json chats -n 10"
    )
    for c in "${chats[@]}"; do
      cmds+=("read --chat=$c -n 200" "read --chat=$c --since 30d" "read --chat=$c --since 2025-01-01 --until 2025-03-01" "search de --chat=$c")
    done
    fail=0
    for i in "${!cmds[@]}"; do
      read -ra args <<< "${cmds[$i]}"
      # Chat names may contain spaces: rejoin everything after --chat=.
      if [[ "${cmds[$i]}" == *--chat=* ]]; then
        pre="${cmds[$i]%%--chat=*}"; rest="${cmds[$i]#*--chat=}"
        name="${rest%% -*}"; tail="${rest#"$name"}"
        read -ra a1 <<< "$pre"; read -ra a2 <<< "$tail"
        args=(${a1[@]+"${a1[@]}"} "--chat=$name" ${a2[@]+"${a2[@]}"}) # bash 3.2: empty array + set -u
      fi
      ./bin/sigq-cgo --dir "$dir" --password "$pw" "${args[@]}" > "$out/cgo.$i" 2>&1; echo "exit $?" >> "$out/cgo.$i"
      ./bin/sigq     --dir "$dir" --password "$pw" "${args[@]}" > "$out/pure.$i" 2>&1; echo "exit $?" >> "$out/pure.$i"
      grep -q '^exit 0$' "$out/cgo.$i" || { echo "FAIL ${args[*]}: $(head -1 "$out/cgo.$i")"; fail=1; continue; }
      if cmp -s "$out/cgo.$i" "$out/pure.$i"; then
        echo "ok   ($(($(wc -l < "$out/cgo.$i") - 1)) lines) ${args[*]}"
      else
        echo "DIFF ${args[*]}"; diff "$out/cgo.$i" "$out/pure.$i" | head -5; fail=1
      fi
    done
    rm -rf "$out"
    exit $fail

# Build the synthetic test-data generator
gen: check-sqlcipher deps
    go build -tags "{{tags}}" -ldflags "{{ldflags}}" -o bin/gen ./cmd/gen

# Synthetic test DB (1M messages, ~1 GB). Password is the simulated keychain item.
testdata: gen
    ./bin/gen --dir testdata/Signal --messages 1000000 --convos 400

# Time a few queries against the test DB
bench: build
    #!/usr/bin/env bash
    set -euo pipefail
    P=test-keychain-password; D=testdata/Signal
    ./bin/sigq --dir $D --password $P version
    ./bin/sigq --dir $D --password $P -v read --chat "Groep 8" --since 7d > /dev/null
    ./bin/sigq --dir $D --password $P -v search "factuur offerte" > /dev/null
    ./bin/sigq --dir $D --password $P -v search xyzzy --since 52w > /dev/null

# Build and run sigq, e.g. `just run chats --since 3d`
[positional-arguments]
run *args: build
    ./bin/sigq "$@"

# Run tests (pure Go)
test: deps
    CGO_ENABLED=0 go test ./...

# Run tests with the cgo backend
test-cgo: check-sqlcipher deps
    go test -tags "{{tags}}" -ldflags "{{ldflags}}" ./...

# Install to $GOBIN (same as go install github.com/gwillem/sigq/cmd/sigq@latest)
install: deps
    CGO_ENABLED=0 go install ./cmd/sigq

# Create go.sum if it is missing
deps:
    @test -f go.sum || go mod tidy

check-sqlcipher:
    @test -f "{{sqlcipher}}/lib/libsqlcipher.{{libext}}" || { echo "SQLCipher not found (sqlcipher={{sqlcipher}}). macOS: brew install sqlcipher"; exit 1; }
    @mkdir -p "{{linkdir}}" && ln -sf "{{sqlcipher}}/lib/libsqlcipher.{{libext}}" "{{linkdir}}/libsqlite3.{{libext}}"

clean:
    rm -rf bin .build
