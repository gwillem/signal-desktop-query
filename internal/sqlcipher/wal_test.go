package sqlcipher

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// WAL layout (spec §5).
const (
	tWALHdr      = 32
	tFrameHdr    = 24
	tFrameSize   = tFrameHdr + tPageSize
	tWALKeyFile  = "testdata/wal.key"
	tWALCommit   = "testdata/wal-committed.db"
	tWALTail     = "testdata/wal-tail.db"
	tWALPages    = 111 // nTruncate of the commit frame (index 27)
	tMainPages   = 94
	tCommitFrame = 27
)

func tWALKey(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile(tWALKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		t.Fatalf("bad key file: %v (len %d)", err, len(k))
	}
	return k
}

func tReadFile(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tWALDir writes the main file of fixture db into a temp dir, plus wal as its
// -wal unless wal is nil, and returns the main path.
func tWALDir(t testing.TB, db string, wal []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "db.sqlite")
	if err := os.WriteFile(p, tReadFile(t, db), 0o600); err != nil {
		t.Fatal(err)
	}
	if wal != nil {
		if err := os.WriteFile(p+"-wal", wal, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// tWALChecksum is SQLite's walChecksumBytes.
func tWALChecksum(bigEndian bool, b []byte, s1, s2 uint32) (uint32, uint32) {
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

func tWALBigEndian(wal []byte) bool { return binary.BigEndian.Uint32(wal)&1 == 1 }

// tFixHeaderChecksum recomputes the WAL header checksum in place.
func tFixHeaderChecksum(wal []byte) {
	s1, s2 := tWALChecksum(tWALBigEndian(wal), wal[:24], 0, 0)
	binary.BigEndian.PutUint32(wal[24:], s1)
	binary.BigEndian.PutUint32(wal[28:], s2)
}

// tRechain recomputes the header checksum and every frame checksum in place,
// so that only HMACs can detect changes to page bytes.
func tRechain(wal []byte) {
	tFixHeaderChecksum(wal)
	be := tWALBigEndian(wal)
	s1, s2 := binary.BigEndian.Uint32(wal[24:]), binary.BigEndian.Uint32(wal[28:])
	for o := tWALHdr; o+tFrameSize <= len(wal); o += tFrameSize {
		s1, s2 = tWALChecksum(be, wal[o:o+8], s1, s2)
		s1, s2 = tWALChecksum(be, wal[o+tFrameHdr:o+tFrameSize], s1, s2)
		binary.BigEndian.PutUint32(wal[o+16:], s1)
		binary.BigEndian.PutUint32(wal[o+20:], s2)
	}
}

type tWALFrames struct {
	byPgno  map[uint32]int // pgno -> frame index, last committed frame wins
	pgnos   []uint32       // pgno of every frame in the file
	dbPages uint32         // 0: no valid commit
}

// tParseWAL replays wal following spec §5, as an independent oracle.
func tParseWAL(t testing.TB, wal []byte) tWALFrames {
	t.Helper()
	var w tWALFrames
	for o := tWALHdr; o+tFrameSize <= len(wal); o += tFrameSize {
		w.pgnos = append(w.pgnos, binary.BigEndian.Uint32(wal[o:]))
	}
	if len(wal) < tWALHdr {
		return w
	}
	magic := binary.BigEndian.Uint32(wal)
	if magic != 0x377f0682 && magic != 0x377f0683 || binary.BigEndian.Uint32(wal[4:]) != 3007000 ||
		binary.BigEndian.Uint32(wal[8:]) != tPageSize {
		return w
	}
	be := tWALBigEndian(wal)
	s1, s2 := tWALChecksum(be, wal[:24], 0, 0)
	if s1 != binary.BigEndian.Uint32(wal[24:]) || s2 != binary.BigEndian.Uint32(wal[28:]) {
		return w
	}
	pending := map[uint32]int{}
	committed := map[uint32]int{}
	for i, o := 0, tWALHdr; o+tFrameSize <= len(wal); i, o = i+1, o+tFrameSize {
		fh := wal[o : o+tFrameHdr]
		if !bytes.Equal(fh[8:16], wal[16:24]) {
			break
		}
		s1, s2 = tWALChecksum(be, fh[:8], s1, s2)
		s1, s2 = tWALChecksum(be, wal[o+tFrameHdr:o+tFrameSize], s1, s2)
		if s1 != binary.BigEndian.Uint32(fh[16:]) || s2 != binary.BigEndian.Uint32(fh[20:]) {
			break
		}
		pending[binary.BigEndian.Uint32(fh)] = i
		if nt := binary.BigEndian.Uint32(fh[4:]); nt > 0 {
			maps.Copy(committed, pending)
			w.dbPages = nt
		}
	}
	w.byPgno = map[uint32]int{}
	for k, v := range committed {
		if k <= w.dbPages {
			w.byPgno[k] = v
		}
	}
	return w
}

// tRefWALPlaintext is the expected Reader output for main file db with wal
// (nil: no WAL), computed from spec §4 and §5.
func tRefWALPlaintext(t testing.TB, db string, wal []byte, key []byte) []byte {
	t.Helper()
	main := tRefPlaintext(t, db, key)
	w := tParseWAL(t, wal)
	if w.dbPages == 0 {
		return main
	}
	out := make([]byte, int(w.dbPages)*tPageSize)
	copy(out, main)

	salt := make([]byte, 16)
	for i, b := range tReadFile(t, db)[:16] {
		salt[i] = b ^ 0x3a
	}
	hkey, err := pbkdf2.Key(sha512.New, string(key), salt, 2, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	for pgno, i := range w.byPgno {
		o := tWALHdr + i*tFrameSize + tFrameHdr
		pg := wal[o : o+tPageSize]
		off := 0
		if pgno == 1 {
			off = 16
		}
		h := hmac.New(sha512.New, hkey)
		h.Write(pg[off : tDataEnd+16])
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], pgno)
		h.Write(le[:])
		if !hmac.Equal(h.Sum(nil), pg[tDataEnd+16:]) {
			t.Fatalf("oracle: frame %d (page %d) HMAC fails", i, pgno)
		}
		dst := out[(pgno-1)*tPageSize : pgno*tPageSize]
		clear(dst)
		cipher.NewCBCDecrypter(blk, pg[tDataEnd:tDataEnd+16]).CryptBlocks(dst[off:tDataEnd], pg[off:tDataEnd])
		if pgno == 1 {
			copy(dst, "SQLite format 3\x00")
			dst[18], dst[19] = 1, 1
		}
	}
	return out
}

func tOpenKey(t testing.TB, path string, key []byte) *Reader {
	t.Helper()
	r, err := Open(path, key)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return r
}

// tWALCase is a main file plus a WAL variant and the expected page count.
type tWALCase struct {
	name  string
	db    string
	wal   func(t testing.TB) []byte // nil result: no -wal file
	pages int64
}

func tWALCases() []tWALCase {
	committed := func(t testing.TB) []byte { return tReadFile(t, tWALCommit+"-wal") }
	return []tWALCase{
		{"committed", tWALCommit, committed, tWALPages},
		{"tail", tWALTail, func(t testing.TB) []byte { return tReadFile(t, tWALTail+"-wal") }, tWALPages},
		{"no wal", tWALCommit, func(testing.TB) []byte { return nil }, tMainPages},
		{"empty wal", tWALCommit, func(testing.TB) []byte { return []byte{} }, tMainPages},
		{"wal shorter than header", tWALCommit, func(t testing.TB) []byte { return committed(t)[:31] }, tMainPages},
		{"header only", tWALCommit, func(t testing.TB) []byte { return committed(t)[:tWALHdr] }, tMainPages},
		{"stale salts", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			binary.BigEndian.PutUint32(w[16:], binary.BigEndian.Uint32(w[16:])+1)
			tFixHeaderChecksum(w)
			return w
		}, tMainPages},
		{"bad header checksum", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			w[27] ^= 0x01
			return w
		}, tMainPages},
		{"bad magic", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			w[3] = 0x84
			tRechain(w)
			return w
		}, tMainPages},
		{"page byte of frame 3 flipped", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			w[tWALHdr+3*tFrameSize+tFrameHdr+100] ^= 0xff
			return w
		}, tMainPages},
		{"frame header of frame 3 flipped", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			w[tWALHdr+3*tFrameSize+2] ^= 0x01 // pgno
			return w
		}, tMainPages},
		{"commit frame cut short", tWALCommit, func(t testing.TB) []byte {
			w := committed(t)
			return w[:len(w)-1]
		}, tMainPages},
	}
}

// T6 (reader level) and T3 (WAL part): Size and full plaintext per WAL variant.
func TestWALReplay(t *testing.T) {
	key := tWALKey(t)
	for _, tc := range tWALCases() {
		t.Run(tc.name, func(t *testing.T) {
			wal := tc.wal(t)
			p := tWALDir(t, tc.db, wal)
			r := tOpenKey(t, p, key)

			size, err := r.Size()
			if err != nil {
				t.Fatal(err)
			}
			if size != tc.pages*tPageSize {
				t.Errorf("Size = %d (%d pages), want %d pages", size, size/tPageSize, tc.pages)
			}

			want := tRefWALPlaintext(t, tc.db, wal, key)
			if int64(len(want)) != tc.pages*tPageSize {
				t.Fatalf("oracle gives %d pages, test expects %d", len(want)/tPageSize, tc.pages)
			}
			got := make([]byte, size)
			tReadAt(t, r, got, 0)
			if !bytes.Equal(got, want) {
				for i := range min(len(got), len(want)) {
					if got[i] != want[i] {
						t.Fatalf("plaintext differs first at offset %d (page %d)", i, i/tPageSize+1)
					}
				}
				t.Fatalf("plaintext length %d, want %d", len(got), len(want))
			}
			if got[18] != 1 || got[19] != 1 {
				t.Errorf("page 1 bytes 18-19 = %d,%d, want 1,1", got[18], got[19])
			}

			// Slices across pages that come from the WAL and the main file.
			for _, rd := range []struct{ off, n int64 }{
				{0, 100}, {100, tPageSize}, {93*tPageSize - 50, 2 * tPageSize}, {size - 10, 10},
			} {
				if rd.off+rd.n > size {
					continue
				}
				b := make([]byte, rd.n)
				tReadAt(t, r, b, rd.off)
				if !bytes.Equal(b, want[rd.off:rd.off+rd.n]) {
					t.Errorf("ReadAt(off %d, len %d) differs", rd.off, rd.n)
				}
			}
		})
	}
}

// Replay changes pages: some served pages differ from the main file alone.
func TestWALChangesPages(t *testing.T) {
	key := tWALKey(t)
	for _, db := range []string{tWALCommit, tWALTail} {
		t.Run(filepath.Base(db), func(t *testing.T) {
			r := tOpenKey(t, tWALDir(t, db, tReadFile(t, db+"-wal")), key)
			got := tReadAll(t, r)
			main := tRefPlaintext(t, db, key)
			changed := 0
			for n := range tMainPages {
				if !bytes.Equal(got[n*tPageSize:(n+1)*tPageSize], main[n*tPageSize:(n+1)*tPageSize]) {
					changed++
				}
			}
			if changed == 0 {
				t.Error("no page of the main file range differs after replay")
			}
			if got[18] != 1 || got[19] != 1 {
				t.Errorf("page 1 bytes 18-19 = %d,%d, want 1,1", got[18], got[19])
			}
		})
	}
}

// The oracle itself: the fixtures have the shape the tests assume.
func TestWALFixtureShape(t *testing.T) {
	for _, tc := range []struct {
		db     string
		frames int
	}{{tWALCommit, 28}, {tWALTail, 138}} {
		wal := tReadFile(t, tc.db+"-wal")
		w := tParseWAL(t, wal)
		if len(w.pgnos) != tc.frames || w.dbPages != tWALPages {
			t.Errorf("%s: %d frames, dbPages %d; want %d, %d", tc.db, len(w.pgnos), w.dbPages, tc.frames, tWALPages)
		}
		if nt := binary.BigEndian.Uint32(wal[tWALHdr+tCommitFrame*tFrameSize+4:]); nt != tWALPages {
			t.Errorf("%s: nTruncate of frame %d = %d", tc.db, tCommitFrame, nt)
		}
	}
}

// T3 (WAL part, HMAC side): a frame that passes the WAL checksum but fails its
// HMAC gives *PageError{Pgno, Frame} on reads of that page, never data.
func TestWALFrameHMAC(t *testing.T) {
	key := tWALKey(t)
	wal := tReadFile(t, tWALCommit+"-wal")
	w := tParseWAL(t, wal)

	// Pick committed frames that are the last one for their page: one for a
	// page inside the main file and one beyond it, if the WAL has them.
	var picks []int
	for _, inMain := range []bool{true, false} {
		for i := 3; i <= tCommitFrame; i++ {
			pgno := w.pgnos[i]
			if w.byPgno[pgno] == i && pgno != 1 && (pgno <= tMainPages) == inMain {
				picks = append(picks, i)
				break
			}
		}
	}
	if len(picks) == 0 {
		t.Fatal("no committed frame is the last for its page")
	}

	for _, i := range picks {
		pgno := w.pgnos[i]
		t.Run(fmt.Sprintf("frame %d page %d", i, pgno), func(t *testing.T) {
			bad := bytes.Clone(wal)
			bad[tWALHdr+i*tFrameSize+tFrameHdr+200] ^= 0xff
			tRechain(bad)
			if tParseWAL(t, bad).dbPages != tWALPages {
				t.Fatal("rechained WAL lost its commit")
			}
			r := tOpenKey(t, tWALDir(t, tWALCommit, bad), key)
			size, err := r.Size()
			if err != nil {
				t.Fatal(err)
			}
			if size != tWALPages*tPageSize {
				t.Fatalf("Size = %d pages, want %d", size/tPageSize, tWALPages)
			}

			off := int64(pgno-1) * tPageSize
			for _, rd := range []struct{ off, n int64 }{{off, tPageSize}, {off + 300, 1}} {
				n, err := r.ReadAt(make([]byte, rd.n), rd.off)
				if n != 0 {
					t.Errorf("page %d: n = %d, want 0", pgno, n)
				}
				var pe *PageError
				if !errors.As(err, &pe) {
					t.Fatalf("page %d (frame %d): err = %v, want *PageError", pgno, i, err)
				}
				if pe.Pgno != pgno || pe.Frame != i {
					t.Errorf("PageError = %+v, want Pgno %d Frame %d", *pe, pgno, i)
				}
			}

			// Every other page still reads and matches the untampered replay.
			want := tRefWALPlaintext(t, tWALCommit, wal, key)
			b := make([]byte, tPageSize)
			for n := int64(1); n <= tWALPages; n++ {
				if uint32(n) == pgno {
					continue
				}
				tReadAt(t, r, b, (n-1)*tPageSize)
				if !bytes.Equal(b, want[(n-1)*tPageSize:n*tPageSize]) {
					t.Errorf("page %d differs", n)
				}
			}
		})
	}
}

// T3: a main-file page error has Frame -1 even when a WAL is replayed.
func TestWALMainPageError(t *testing.T) {
	key := tWALKey(t)
	wal := tReadFile(t, tWALCommit+"-wal")
	w := tParseWAL(t, wal)
	var pgno uint32
	for n := uint32(2); n <= tMainPages; n++ {
		if _, ok := w.byPgno[n]; !ok {
			pgno = n
			break
		}
	}
	if pgno == 0 {
		t.Skip("every main-file page is in the WAL")
	}
	p := tWALDir(t, tWALCommit, wal)
	tFlipByte(t, p, int64(pgno-1)*tPageSize+50)
	r := tOpenKey(t, p, key)
	n, err := r.ReadAt(make([]byte, tPageSize), int64(pgno-1)*tPageSize)
	var pe *PageError
	if n != 0 || !errors.As(err, &pe) {
		t.Fatalf("n = %d, err = %v; want 0, *PageError", n, err)
	}
	if pe.Pgno != pgno || pe.Frame != -1 {
		t.Errorf("PageError = %+v, want Pgno %d Frame -1", *pe, pgno)
	}
}

// A WAL file over 256 MB (SQLite does not shrink it after a checkpoint) is
// read like any other: only its valid frames count, the rest is not read.
func TestWALLargeFile(t *testing.T) {
	p := tWALDir(t, tWALCommit, tReadFile(t, tWALCommit+"-wal"))
	want := tReadAll(t, tOpenKey(t, p, tWALKey(t)))
	// 300 MiB, sparse: zero frames after the valid ones end the WAL.
	const size = 300 << 20
	if err := os.Truncate(p+"-wal", size); err != nil {
		t.Fatal(err)
	}
	if got := tReadAll(t, tOpenKey(t, p, tWALKey(t))); !bytes.Equal(got, want) {
		t.Fatal("plaintext differs after growing the WAL file")
	}
	st, err := os.Stat(p + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != size {
		t.Errorf("-wal size changed to %d", st.Size())
	}
}

// T7 with a WAL present.
func TestWALNoWrites(t *testing.T) {
	key := tWALKey(t)
	for _, db := range []string{tWALCommit, tWALTail} {
		t.Run(filepath.Base(db), func(t *testing.T) {
			p := tWALDir(t, db, tReadFile(t, db+"-wal"))
			dir := filepath.Dir(p)
			old := time.Now().Add(-time.Hour).Truncate(time.Second)
			for _, f := range []string{p, p + "-wal"} {
				if err := os.Chtimes(f, old, old); err != nil {
					t.Fatal(err)
				}
			}
			before := tSnapshot(t, dir)
			mainBytes, walBytes := tReadFile(t, p), tReadFile(t, p+"-wal")

			r, err := Open(p, key)
			if err != nil {
				t.Fatal(err)
			}
			tReadAll(t, r)
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}

			after := tSnapshot(t, dir)
			if len(after) != len(before) {
				t.Errorf("dir entries: before %v, after %v", before, after)
			}
			for name, b := range before {
				if a, ok := after[name]; !ok || a != b {
					t.Errorf("%s: before %+v, after %+v", name, b, a)
				}
			}
			if !bytes.Equal(tReadFile(t, p), mainBytes) || !bytes.Equal(tReadFile(t, p+"-wal"), walBytes) {
				t.Error("file content changed")
			}
		})
	}
}

// T8 for the WAL parser: arbitrary -wal bytes next to a valid main file.
func FuzzWAL(f *testing.F) {
	wal, err := os.ReadFile(tWALCommit + "-wal")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wal, false, int64(0), uint16(4096))
	f.Add(wal[:tWALHdr+tFrameSize], false, int64(0), uint16(100))
	f.Add(wal[:tWALHdr], true, int64(4096*100), uint16(4096))
	f.Add(wal[:100], true, int64(-1), uint16(10))
	f.Add([]byte{}, false, int64(4096*110), uint16(65535))

	main := tReadFile(f, tWALCommit)
	key := tWALKey(f)
	f.Fuzz(func(t *testing.T, w []byte, rechain bool, off int64, n uint16) {
		if rechain && len(w) >= tWALHdr {
			w = bytes.Clone(w)
			tRechain(w)
		}
		p := filepath.Join(t.TempDir(), "db.sqlite")
		if err := os.WriteFile(p, main, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p+"-wal", w, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := Open(p, key)
		if err != nil {
			return
		}
		defer r.Close() //nolint:errcheck
		if _, err := r.Size(); err != nil {
			t.Logf("Size: %v", err)
		}
		buf := make([]byte, n)
		got, err := r.ReadAt(buf, off)
		if got < 0 || got > len(buf) {
			t.Fatalf("n = %d, len(p) = %d", got, len(buf))
		}
		if err == nil && got != len(buf) {
			t.Fatalf("short read without error: n = %d, len(p) = %d", got, len(buf))
		}
	})
}
