//go:build cgo && !purego

// Package sqldb opens a Signal Desktop database. This file is the cgo
// backend (mattn/go-sqlite3 linked against SQLCipher); sqldb_purego.go is
// the pure-Go one.
package sqldb

/*
#cgo CFLAGS: -DSQLITE_HAS_CODEC
#cgo LDFLAGS: -lsqlcipher
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

// mattn/go-sqlite3 runs PRAGMAs that read the schema before its ConnectHook,
// which fails on an encrypted file. An auto extension runs inside
// sqlite3_open_v2 itself, so the key is set before anything touches the file.
static char *sigq_key = 0;

// Declared here too, in case sqlite3.h comes from plain SQLite: linking then
// fails loudly instead of silently opening without encryption.
int sqlite3_key(sqlite3 *db, const void *pKey, int nKey);

static int sigq_keyhook(sqlite3 *db, char **pzErrMsg, const void *pApi) {
	// Keep SQLCipher's own error logging off stderr; sigq reports errors itself.
	sqlite3_exec(db, "PRAGMA cipher_log_level = NONE", 0, 0, 0);
	if (sigq_key) return sqlite3_key(db, sigq_key, (int)strlen(sigq_key));
	return SQLITE_OK;
}

static int sigq_set_key(const char *key) {
	if (sigq_key) { memset(sigq_key, 0, strlen(sigq_key)); free(sigq_key); }
	sigq_key = strdup(key);
	return sqlite3_auto_extension((void (*)(void))sigq_keyhook);
}
*/
import "C"

import (
	"database/sql"
	"fmt"
	"strings"
	"unsafe"

	_ "github.com/mattn/go-sqlite3"
)

// Open opens path with a raw 256-bit key (64 hex chars). With a raw key,
// SQLCipher skips PBKDF2, so opening costs no key derivation.
func Open(path, key string, readOnly bool) (*sql.DB, error) {
	if !hexKeyRE.MatchString(key) {
		return nil, fmt.Errorf("unexpected key format (want 64 hex characters)")
	}
	ck := C.CString("x'" + key + "'")
	rc := C.sigq_set_key(ck)
	C.free(unsafe.Pointer(ck))
	if rc != C.SQLITE_OK {
		return nil, fmt.Errorf("registering key hook failed (rc=%d)", int(rc))
	}
	dsn := "file:" + path
	if readOnly {
		dsn += "?mode=ro"
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := check(db); err != nil {
		db.Close() //nolint:errcheck
		return nil, err
	}
	if readOnly {
		if _, err := db.Exec("PRAGMA query_only = 1"); err != nil {
			db.Close() //nolint:errcheck
			return nil, err
		}
	}
	return db, nil
}

// check verifies that SQLCipher (not plain SQLite) is linked in, and that the
// SQLite version can parse Signal's schema (STRICT tables, ->> operator).
func check(db *sql.DB) error {
	var cipher, version string
	if err := db.QueryRow("PRAGMA cipher_version").Scan(&cipher); err != nil && err != sql.ErrNoRows {
		if strings.Contains(err.Error(), "not a database") {
			return fmt.Errorf("cannot decrypt the database: wrong key, or not a Signal Desktop database")
		}
		return fmt.Errorf("opening database: %w", err)
	}
	if cipher == "" {
		return fmt.Errorf("binary is linked against plain SQLite, not SQLCipher: rebuild with `just` (needs `brew install sqlcipher`)")
	}
	if err := db.QueryRow("SELECT sqlite_version()").Scan(&version); err != nil {
		return fmt.Errorf("reading SQLite version: %w", err)
	}
	var maj, min, patch int
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &maj, &min, &patch); err != nil {
		return fmt.Errorf("parsing SQLite version %q: %w", version, err)
	}
	if maj < 3 || (maj == 3 && min < 38) {
		return fmt.Errorf("SQLite %s (SQLCipher %s) is too old: Signal's schema needs SQLite >= 3.38", version, cipher)
	}
	return nil
}

// Versions returns the linked SQLite and SQLCipher versions.
func Versions(db *sql.DB) (sqlite, cipher string, err error) {
	if err = db.QueryRow("SELECT sqlite_version()").Scan(&sqlite); err != nil {
		return "", "", err
	}
	err = db.QueryRow("PRAGMA cipher_version").Scan(&cipher)
	return sqlite, cipher, err
}

// NeedsStableRun is false: SQLite's WAL locks give each read transaction a
// consistent snapshot, so cmd/sigq runs a command once and streams its output.
const NeedsStableRun = false
