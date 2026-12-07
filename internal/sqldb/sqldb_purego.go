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
	"sync/atomic"

	_ "github.com/ncruces/go-sqlite3/driver" // registers "sqlite3"
	"github.com/ncruces/go-sqlite3/vfs/readervfs"

	"sigq/internal/sqlcipher"
)

var vfsSeq atomic.Int64

// Open opens path read-only with a raw 256-bit key (64 hex chars). The
// pure-Go backend cannot write: readOnly must be true. Committed frames in
// the -wal file are applied by sqlcipher.Reader.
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
	r, err := sqlcipher.Open(path, k)
	if err != nil {
		return nil, err
	}
	// readervfs names are global; give each Open its own. The reader stays
	// registered for the process lifetime: a sigq run opens at most a few.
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

// Versions returns the SQLite version and "pure-go" as the cipher.
func Versions(db *sql.DB) (sqlite, cipher string, err error) {
	err = db.QueryRow("SELECT sqlite_version()").Scan(&sqlite)
	return sqlite, "pure-go", err
}
