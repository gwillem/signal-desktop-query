# Builds sigq against a system SQLCipher.
#   macOS: brew install sqlcipher && just
#   Linux: just sqlcipher=/prefix   (needs lib/libsqlcipher.so and include/sqlcipher/sqlite3.h)
#
# mattn/go-sqlite3's libsqlite3 tag always adds -lsqlite3. To make sure every
# SQLite symbol comes from SQLCipher, .build/lib holds a libsqlite3 symlink to
# libsqlcipher and is searched first. sigq also checks at runtime
# (PRAGMA cipher_version) that SQLCipher is really linked in.

sqlcipher := `brew --prefix sqlcipher 2>/dev/null || true`
libext    := if os() == "macos" { "dylib" } else { "so" }
linkdir   := justfile_directory() / ".build/lib"
tags      := "libsqlite3 sqlite_fts5"

export CGO_ENABLED := "1"
export CGO_CFLAGS  := "-DSQLITE_HAS_CODEC -I" + sqlcipher + "/include/sqlcipher -I" + sqlcipher + "/include"
# No -lsqlcipher or -rpath here: cgo repeats CGO_LDFLAGS for every cgo package,
# so ld warns about duplicates. internal/sqldb links sqlcipher; rpath goes via -extldflags.
export CGO_LDFLAGS := "-L" + linkdir + " -L" + sqlcipher + "/lib"
ldflags   := "-extldflags=-Wl,-rpath," + sqlcipher + "/lib"

# Build bin/sigq
build: check-sqlcipher deps
    go build -tags "{{tags}}" -ldflags "{{ldflags}}" -o bin/sigq ./cmd/sigq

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

# Run tests
test: check-sqlcipher deps
    go test -tags "{{tags}}" -ldflags "{{ldflags}}" ./...

# Install to ~/bin
install: build
    install -m 0755 bin/sigq {{home_directory()}}/bin/sigq

# Create go.sum if it is missing
deps:
    @test -f go.sum || go mod tidy

check-sqlcipher:
    @test -f "{{sqlcipher}}/lib/libsqlcipher.{{libext}}" || { echo "SQLCipher not found (sqlcipher={{sqlcipher}}). macOS: brew install sqlcipher"; exit 1; }
    @mkdir -p "{{linkdir}}" && ln -sf "{{sqlcipher}}/lib/libsqlcipher.{{libext}}" "{{linkdir}}/libsqlite3.{{libext}}"

clean:
    rm -rf bin .build
