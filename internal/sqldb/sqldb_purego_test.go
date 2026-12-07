//go:build !cgo || purego

package sqldb

import (
	"bytes"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No t.Parallel in this file: the WAL tests swap os.Stderr.

const (
	pgFixture = "../sqlcipher/testdata/plain.db"
	pgKeyFile = "../sqlcipher/testdata/plain.key"
	pgWarning = "sigq: Signal has uncheckpointed writes; the newest messages may be missing"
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

// pgWarmUp opens the fixture once so driver start-up does not count toward
// the WAL wait timings.
func pgWarmUp(t *testing.T) {
	t.Helper()
	db, err := Open(pgFixture, pgKey(t), true)
	if err != nil {
		t.Fatal(err)
	}
	pgCounts(t, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// T6 (purego part): a -wal that stays non-empty.
func TestPuregoWALStays(t *testing.T) {
	pgWarmUp(t)
	p := pgCopyFixture(t)
	wal := bytes.Repeat([]byte{0x5a}, 32+24+4096)
	if err := os.WriteFile(p+"-wal", wal, 0o600); err != nil {
		t.Fatal(err)
	}

	var elapsed time.Duration
	stderr := pgCaptureStderr(t, func() {
		start := time.Now()
		db, err := Open(p, pgKey(t), true)
		if err != nil {
			t.Errorf("Open: %v", err)
			return
		}
		defer db.Close() //nolint:errcheck
		// The main file's data is served.
		m, c := pgCounts(t, db)
		elapsed = time.Since(start)
		if m != 300 || c != 10 {
			t.Errorf("messages = %d, conversations = %d; want 300, 10", m, c)
		}
	})

	// Spec §5: wait 100 ms and recheck, at most 3 times.
	if elapsed < 250*time.Millisecond {
		t.Errorf("Open + query took %v, want >= ~300 ms of waiting", elapsed)
	}
	if n := strings.Count(stderr, pgWarning); n != 1 {
		t.Errorf("warning printed %d times; stderr = %q", n, stderr)
	}
	st, err := os.Stat(p + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != int64(len(wal)) {
		t.Errorf("-wal size changed: %d -> %d", len(wal), st.Size())
	}
}

// T6 (purego part): a -wal that is truncated while Open waits, an empty -wal
// and no -wal at all give no warning.
func TestPuregoWALNoWarning(t *testing.T) {
	pgWarmUp(t)
	for _, tc := range []struct {
		name     string
		wal      []byte // nil: no -wal file
		truncate bool   // truncate the -wal to 0 bytes after 150 ms
	}{
		{"truncated during wait", bytes.Repeat([]byte{0x5a}, 32+24+4096), true},
		{"empty", []byte{}, false},
		{"absent", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pgCopyFixture(t)
			if tc.wal != nil {
				if err := os.WriteFile(p+"-wal", tc.wal, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			if tc.truncate {
				go func() {
					time.Sleep(150 * time.Millisecond)
					done <- os.Truncate(p+"-wal", 0)
				}()
			} else {
				done <- nil
			}

			stderr := pgCaptureStderr(t, func() {
				db, err := Open(p, pgKey(t), true)
				if err != nil {
					t.Errorf("Open: %v", err)
					return
				}
				defer db.Close() //nolint:errcheck
				if m, c := pgCounts(t, db); m != 300 || c != 10 {
					t.Errorf("messages = %d, conversations = %d; want 300, 10", m, c)
				}
			})
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stderr, pgWarning) {
				t.Errorf("unexpected warning; stderr = %q", stderr)
			}
		})
	}
}
