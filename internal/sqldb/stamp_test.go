package sqldb

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var stT0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func stWrite(t *testing.T, path string, data string, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func stTake(t *testing.T, path string) Stamp {
	t.Helper()
	s, err := TakeStamp(path)
	if err != nil {
		t.Fatalf("TakeStamp: %v", err)
	}
	return s
}

func TestStamp(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hasWAL bool
		change func(t *testing.T, db, wal string)
		equal  bool
	}{
		{"unchanged", true, func(*testing.T, string, string) {}, true},
		{"unchanged, no wal", false, func(*testing.T, string, string) {}, true},
		{"main size", true, func(t *testing.T, db, _ string) { stWrite(t, db, "main+", stT0) }, false},
		{"main mtime", true, func(t *testing.T, db, _ string) {
			if err := os.Chtimes(db, stT0, stT0.Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"wal size", true, func(t *testing.T, _, wal string) { stWrite(t, wal, "", stT0) }, false},
		{"wal mtime", true, func(t *testing.T, _, wal string) {
			if err := os.Chtimes(wal, stT0, stT0.Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"wal appears", false, func(t *testing.T, _, wal string) { stWrite(t, wal, "wal", stT0) }, false},
		{"wal disappears", true, func(t *testing.T, _, wal string) {
			if err := os.Remove(wal); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "db.sqlite")
			wal := db + "-wal"
			stWrite(t, db, "main", stT0)
			if tc.hasWAL {
				stWrite(t, wal, "wal", stT0)
			}
			before := stTake(t, db)
			if !before.Equal(before) {
				t.Fatal("stamp not equal to itself")
			}
			tc.change(t, db, wal)
			after := stTake(t, db)
			if got := before.Equal(after); got != tc.equal {
				t.Errorf("Equal = %v, want %v", got, tc.equal)
			}
			if got := after.Equal(before); got != tc.equal {
				t.Errorf("reverse Equal = %v, want %v", got, tc.equal)
			}
		})
	}
}

// A file written in the last few milliseconds may be written again within the
// same mtime tick on coarse filesystems; TakeStamp waits that out.
func TestTakeStampWaitsForFreshWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db.sqlite")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if _, err := TakeStamp(p); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d < 15*time.Millisecond {
		t.Errorf("fresh file: TakeStamp took %v, want it to wait", d)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	t0 = time.Now()
	if _, err := TakeStamp(p); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 10*time.Millisecond {
		t.Errorf("old file: TakeStamp took %v, want no wait", d)
	}
}
