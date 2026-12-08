//go:build !cgo_sqlcipher

package sqldb

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No t.Parallel in this file: TestPuregoWAL swaps os.Stderr.

const (
	pgFixture = "../sqlcipher/testdata/plain.db"
	pgKeyFile = "../sqlcipher/testdata/plain.key"
)

func pgKey(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(pgKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// pgCopyFixture copies plain.db into a fresh temp dir and returns its path.
func pgCopyFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(pgFixture)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "plain.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func pgOpen(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := Open(path, pgKey(t), true)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

func pgCounts(t *testing.T, db *sql.DB) (messages, convos int) {
	t.Helper()
	if err := db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&messages); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM conversations`).Scan(&convos); err != nil {
		t.Fatal(err)
	}
	return messages, convos
}

// pgCaptureStderr runs fn with os.Stderr redirected to a pipe and returns what
// was written to it.
func pgCaptureStderr(t *testing.T, fn func()) string {
	t.Helper()
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = wr
	restored := false
	restore := func() {
		if !restored {
			os.Stderr = orig
			restored = true
		}
	}
	t.Cleanup(restore)

	out := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(rd) // a pipe read error only shortens the captured text
		out <- b
	}()
	fn()
	restore()
	if err := wr.Close(); err != nil {
		t.Fatal(err)
	}
	s := string(<-out)
	if err := rd.Close(); err != nil {
		t.Fatal(err)
	}
	return s
}

// T5
func TestPuregoFixture(t *testing.T) {
	db := pgOpen(t, pgFixture)

	var ic string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil {
		t.Fatal(err)
	}
	if ic != "ok" {
		t.Errorf("integrity_check = %q", ic)
	}
	// cmd/gen inserts exactly --messages and --convos rows (300, 10).
	if m, c := pgCounts(t, db); m != 300 || c != 10 {
		t.Errorf("messages = %d, conversations = %d; want 300, 10", m, c)
	}

	_, cipher, err := Versions(db)
	if err != nil {
		t.Fatal(err)
	}
	if cipher != "pure-go" {
		t.Errorf("cipher version = %q, want pure-go", cipher)
	}
}

func TestPuregoWrongKey(t *testing.T) {
	k := []byte(pgKey(t))
	if k[0] == '0' {
		k[0] = '1'
	} else {
		k[0] = '0'
	}
	db, err := Open(pgFixture, string(k), true)
	if err == nil {
		// sql.Open may be lazy; the first query must fail then.
		defer db.Close() //nolint:errcheck
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&n); err == nil {
			t.Fatal("wrong key: no error")
		}
	}
}

func TestPuregoReadWrite(t *testing.T) {
	p := pgCopyFixture(t)
	db, err := Open(p, pgKey(t), false)
	if err == nil {
		db.Close() //nolint:errcheck
		t.Fatal("Open with readOnly=false: no error")
	}
}

// T7 through the SQL layer: no -shm, -journal or other files appear, and the
// database is not touched.
func TestPuregoNoWrites(t *testing.T) {
	p := pgCopyFixture(t)
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	db, err := Open(p, pgKey(t), true)
	if err != nil {
		t.Fatal(err)
	}
	pgCounts(t, db)
	var ic string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	ents, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "plain.db" {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Errorf("dir holds %v, want only plain.db", names)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(old) {
		t.Errorf("mtime changed: %v -> %v", old, st.ModTime())
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("database content changed")
	}
}

const (
	pgWALCommitted = "../sqlcipher/testdata/wal-committed.db"
	pgWALTail      = "../sqlcipher/testdata/wal-tail.db"
	pgWALKeyFile   = "../sqlcipher/testdata/wal.key"
)

// pgWALChecksum is SQLite's walChecksumBytes.
func pgWALChecksum(bigEndian bool, b []byte, s1, s2 uint32) (uint32, uint32) {
	order := binary.ByteOrder(binary.LittleEndian)
	if bigEndian {
		order = binary.BigEndian
	}
	for i := 0; i+8 <= len(b); i += 8 {
		s1 += order.Uint32(b[i:]) + s2
		s2 += order.Uint32(b[i+4:]) + s1
	}
	return s1, s2
}

func pgReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// T6 through sqldb.Open: committed WAL frames are replayed, uncommitted, stale
// and badly headed ones are not, and a non-empty WAL gives no warning.
func TestPuregoWAL(t *testing.T) {
	b, err := os.ReadFile(pgWALKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(b))

	for _, tc := range []struct {
		name            string
		db              string
		wal             func(t *testing.T) []byte
		messages, extra int // extra: rows with id 'walmsg-%'
	}{
		{"committed", pgWALCommitted, func(t *testing.T) []byte { return pgReadFile(t, pgWALCommitted+"-wal") }, 350, 50},
		{"uncommitted tail", pgWALTail, func(t *testing.T) []byte { return pgReadFile(t, pgWALTail+"-wal") }, 350, 50},
		{"stale salts", pgWALCommitted, func(t *testing.T) []byte {
			w := pgReadFile(t, pgWALCommitted+"-wal")
			binary.BigEndian.PutUint32(w[16:], binary.BigEndian.Uint32(w[16:])+1)
			s1, s2 := pgWALChecksum(binary.BigEndian.Uint32(w)&1 == 1, w[:24], 0, 0)
			binary.BigEndian.PutUint32(w[24:], s1)
			binary.BigEndian.PutUint32(w[28:], s2)
			return w
		}, 300, 0},
		{"bad header checksum", pgWALCommitted, func(t *testing.T) []byte {
			w := pgReadFile(t, pgWALCommitted+"-wal")
			w[29] ^= 0x01
			return w
		}, 300, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "db.sqlite")
			if err := os.WriteFile(p, pgReadFile(t, tc.db), 0o600); err != nil {
				t.Fatal(err)
			}
			wal := tc.wal(t)
			if err := os.WriteFile(p+"-wal", wal, 0o600); err != nil {
				t.Fatal(err)
			}

			stderr := pgCaptureStderr(t, func() {
				db, err := Open(p, key, true)
				if err != nil {
					t.Errorf("Open: %v", err)
					return
				}
				defer db.Close() //nolint:errcheck

				var ic string
				if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil {
					t.Fatal(err)
				}
				if ic != "ok" {
					t.Errorf("integrity_check = %q", ic)
				}
				m, c := pgCounts(t, db)
				if m != tc.messages || c != 10 {
					t.Errorf("messages = %d, conversations = %d; want %d, 10", m, c, tc.messages)
				}
				var walmsg, walBody, tail int
				if err := db.QueryRow(`SELECT
					(SELECT COUNT(*) FROM messages WHERE id LIKE 'walmsg-%'),
					(SELECT COUNT(*) FROM messages WHERE body LIKE 'walmsg %'),
					(SELECT COUNT(*) FROM messages WHERE id LIKE 'tailmsg%' OR body LIKE 'tailmsg%')`).Scan(&walmsg, &walBody, &tail); err != nil {
					t.Fatal(err)
				}
				if walmsg != tc.extra || walBody != tc.extra {
					t.Errorf("walmsg rows: %d by id, %d by body; want %d", walmsg, walBody, tc.extra)
				}
				if tail != 0 {
					t.Errorf("%d uncommitted tailmsg rows visible", tail)
				}
			})
			if stderr != "" {
				t.Errorf("unexpected stderr: %q", stderr)
			}

			// F4: nothing created or changed next to the database.
			ents, err := os.ReadDir(filepath.Dir(p))
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 2 {
				var names []string
				for _, e := range ents {
					names = append(names, e.Name())
				}
				t.Errorf("dir holds %v, want db.sqlite and db.sqlite-wal", names)
			}
			if !bytes.Equal(pgReadFile(t, p+"-wal"), wal) {
				t.Error("-wal changed")
			}
		})
	}
}
