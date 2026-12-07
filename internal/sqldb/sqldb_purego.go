//go:build !cgo || purego

// Package sqldb opens a Signal Desktop database. This file is the pure-Go
// backend: ncruces/go-sqlite3 reads the plaintext that sqlcipher.Reader
// serves, through readervfs. sqldb_cgo.go is the cgo one.
package sqldb

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync/atomic"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver" // registers "sqlite3"
	"github.com/ncruces/go-sqlite3/vfs/readervfs"

	"sigq/internal/sqlcipher"
)

// WAL wait: Signal checkpoints right after each write, so a non-empty -wal
// is normally gone within milliseconds.
var (
	walTries = 3
	walWait  = 100 * time.Millisecond
	vfsSeq   atomic.Int64
)

// WALWarning is printed to stderr when the -wal file stays non-empty.
const WALWarning = "sigq: Signal has uncheckpointed writes; the newest messages may be missing"

// Open opens path read-only with a raw 256-bit key (64 hex chars). The
// pure-Go backend cannot write: readOnly must be true. Frames in the -wal
// file are not replayed; see docs/pure-go.md §5.
func Open(path, key string, readOnly bool) (*sql.DB, error) {
	if !readOnly {
		return nil, errors.New("the pure-Go backend is read-only; build with cgo to write")
	}
	if !hexKeyRE.MatchString(key) {
		return nil, fmt.Errorf("unexpected key format (want 64 hex characters)")
	}
	k, err := hex.DecodeString(key)
	if err != nil {
		return nil, err
	}
	if err := waitWAL(path); err != nil {
		return nil, err
	}
	r, err := sqlcipher.Open(path, k)
	if err != nil {
		return nil, err
	}
	// readervfs names are global; give each Open its own.
	name := fmt.Sprintf("sigq-%d.db", vfsSeq.Add(1))
	readervfs.Create(name, r)
	db, err := sql.Open("sqlite3", "file:"+name+"?vfs=reader")
	if err != nil {
		readervfs.Delete(name)
		r.Close() //nolint:errcheck
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close() //nolint:errcheck
		return nil, err
	}
	return db, nil
}

// waitWAL waits until path+"-wal" is missing or empty, then returns. If it
// stays non-empty, it prints WALWarning and returns without error.
func waitWAL(path string) error {
	for i := 0; ; i++ {
		st, err := os.Stat(path + "-wal")
		if errors.Is(err, fs.ErrNotExist) || (err == nil && st.Size() == 0) {
			return nil
		}
		if err != nil {
			return err
		}
		if i == walTries {
			fmt.Fprintln(os.Stderr, WALWarning)
			return nil
		}
		time.Sleep(walWait)
	}
}

// Versions returns the SQLite version and "pure-go" as the cipher.
func Versions(db *sql.DB) (sqlite, cipher string, err error) {
	err = db.QueryRow("SELECT sqlite_version()").Scan(&sqlite)
	return sqlite, "pure-go", err
}
