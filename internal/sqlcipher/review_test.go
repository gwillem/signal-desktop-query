package sqlcipher

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// tWantPageError fails unless err is a *PageError for pgno and frame.
func tWantPageError(t *testing.T, err error, pgno uint32, frame int) {
	t.Helper()
	pe, ok := errors.AsType[*PageError](err)
	if !ok || pe.Pgno != pgno || pe.Frame != frame {
		t.Fatalf("err = %v, want *PageError{Pgno: %d, Frame: %d}", err, pgno, frame)
	}
}

// A main file that shrinks after Open (a checkpoint truncating it) must give a
// PageError, never zeros that skipped the HMAC check.
func TestMainFileShrunkAfterOpen(t *testing.T) {
	p := tCopyFixture(t)
	r := tOpen(t, p)
	if err := os.Truncate(p, 47*pageSize); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, pageSize)
	n, err := r.ReadAt(buf, 60*pageSize)
	if n != 0 {
		t.Fatalf("n = %d, want 0", n)
	}
	tWantPageError(t, err, 61, -1)
	n, err = r.ReadAt(buf[:100], 60*pageSize+10) // partial read inside the page
	if n != 0 {
		t.Fatalf("partial: n = %d, want 0", n)
	}
	tWantPageError(t, err, 61, -1)
}

// A commit that claims more pages than the main file and the WAL hold must
// not serve the missing pages as zeros.
func TestWALPagesMissingEverywhere(t *testing.T) {
	w := tReadFile(t, tWALCommit+"-wal")
	binary.BigEndian.PutUint32(w[tWALHdr+27*tFrameSize+4:], 200) // nTruncate of the commit frame
	tRechain(w)
	r := tOpenKey(t, tWALDir(t, tWALCommit, w), tWALKey(t))
	if size, _ := r.Size(); size != 200*pageSize {
		t.Fatalf("Size = %d pages, want 200", size/pageSize)
	}
	_, err := r.ReadAt(make([]byte, pageSize), 150*pageSize)
	tWantPageError(t, err, 151, -1)
}

// A WAL with a valid header checksum but a version or page size sigq does not
// know is an error, as in SQLite, never a silent fallback to older data.
func TestWALUnknownFormat(t *testing.T) {
	for name, edit := range map[string]func([]byte){
		"version":   func(w []byte) { binary.BigEndian.PutUint32(w[4:], 3007001) },
		"page size": func(w []byte) { binary.BigEndian.PutUint32(w[8:], 8192) },
	} {
		w := tReadFile(t, tWALCommit+"-wal")
		edit(w)
		tRechain(w)
		if _, err := Open(tWALDir(t, tWALCommit, w), tWALKey(t)); err == nil {
			t.Errorf("%s: Open succeeded, want error", name)
		}
	}
}

// A damaged page 1 is reported as a wrong key, but must still carry the
// PageError so a run that overlapped a checkpoint is retried.
func TestPage1FailureKeepsPageError(t *testing.T) {
	p := tCopyFixture(t)
	tFlipByte(t, p, 200)
	_, err := Open(p, tKey(t))
	if !errors.Is(err, ErrWrongKey) {
		t.Fatalf("err = %v, want ErrWrongKey", err)
	}
	tWantPageError(t, err, 1, -1)
}
