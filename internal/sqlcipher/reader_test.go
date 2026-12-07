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
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Spec constants (§4), prefixed to avoid clashing with names in the implementation.
const (
	tPageSize = 4096
	tReserve  = 80
	tDataEnd  = tPageSize - tReserve // 4016
	tFixture  = "testdata/plain.db"
	tKeyFile  = "testdata/plain.key"
)

func tKey(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile(tKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		t.Fatalf("bad key file: %v (len %d)", err, len(k))
	}
	return k
}

// tCopyFixture copies plain.db into a fresh temp dir and returns its path.
func tCopyFixture(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile(tFixture)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "plain.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func tFlipByte(t testing.TB, path string, off int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}

func tOpen(t testing.TB, path string) *Reader {
	t.Helper()
	r, err := Open(path, tKey(t))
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

// tReadAt reads len(p) bytes and accepts io.EOF only together with a full read,
// as io.ReaderAt allows.
func tReadAt(t testing.TB, r io.ReaderAt, p []byte, off int64) {
	t.Helper()
	n, err := r.ReadAt(p, off)
	if n != len(p) {
		t.Fatalf("ReadAt(len %d, off %d): n = %d, err = %v", len(p), off, n, err)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt(len %d, off %d): %v", len(p), off, err)
	}
}

// tReadAll reads the whole plaintext through r in one ReadAt call.
func tReadAll(t testing.TB, r *Reader) []byte {
	t.Helper()
	size, err := r.Size()
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, size)
	tReadAt(t, r, p, 0)
	return p
}

// tRefPlaintext decrypts the file at path following spec §4 with the standard
// library only. It is an independent oracle for the Reader's output.
func tRefPlaintext(t testing.TB, path string, key []byte) []byte {
	t.Helper()
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(file)%tPageSize != 0 {
		t.Fatalf("file size %d is not a multiple of %d", len(file), tPageSize)
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = file[i] ^ 0x3a
	}
	hkey, err := pbkdf2.Key(sha512.New, string(key), salt, 2, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(file))
	for n := 1; n*tPageSize <= len(file); n++ {
		pg := file[(n-1)*tPageSize : n*tPageSize]
		off := 0
		if n == 1 {
			off = 16
		}
		h := hmac.New(sha512.New, hkey)
		h.Write(pg[off : tDataEnd+16])
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], uint32(n))
		h.Write(le[:])
		if !hmac.Equal(h.Sum(nil), pg[tDataEnd+16:]) {
			t.Fatalf("oracle: page %d HMAC fails", n)
		}
		dst := out[(n-1)*tPageSize:]
		cipher.NewCBCDecrypter(blk, pg[tDataEnd:tDataEnd+16]).CryptBlocks(dst[off:tDataEnd], pg[off:tDataEnd])
		if n == 1 {
			copy(dst, "SQLite format 3\x00")
			dst[18], dst[19] = 1, 1
		}
	}
	return out
}

// T1
func TestOpenPlain(t *testing.T) {
	r := tOpen(t, tFixture)

	st, err := os.Stat(tFixture)
	if err != nil {
		t.Fatal(err)
	}
	size, err := r.Size()
	if err != nil {
		t.Fatal(err)
	}
	if size != st.Size() {
		t.Errorf("Size = %d, file size %d", size, st.Size())
	}

	pg := make([]byte, tPageSize)
	tReadAt(t, r, pg, 0)
	if !bytes.HasPrefix(pg, []byte("SQLite format 3\x00")) {
		t.Errorf("page 1 starts with %q", pg[:16])
	}
	if got := binary.BigEndian.Uint16(pg[16:18]); got != tPageSize {
		t.Errorf("page size = %d, want %d", got, tPageSize)
	}
	if pg[18] != 1 || pg[19] != 1 {
		t.Errorf("bytes 18-19 = %d,%d, want 1,1", pg[18], pg[19])
	}
	if pg[20] != tReserve {
		t.Errorf("reserve = %d, want %d", pg[20], tReserve)
	}
	if !bytes.Equal(pg[tDataEnd:], make([]byte, tReserve)) {
		t.Error("reserved bytes of page 1 are not zero")
	}
}

// T1, checked against an independent decryption of the fixture.
func TestPlaintextMatchesReference(t *testing.T) {
	r := tOpen(t, tFixture)
	got := tReadAll(t, r)
	want := tRefPlaintext(t, tFixture, tKey(t))
	if len(got) != len(want) {
		t.Fatalf("plaintext is %d bytes, want %d", len(got), len(want))
	}
	if !bytes.Equal(got, want) {
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("plaintext differs from reference first at offset %d (page %d)", i, i/tPageSize+1)
			}
		}
	}
}

// T2
func TestOpenErrors(t *testing.T) {
	key := tKey(t)
	wrong := bytes.Clone(key)
	wrong[0] ^= 1

	t.Run("wrong key", func(t *testing.T) {
		r, err := Open(tFixture, wrong)
		if !errors.Is(err, ErrWrongKey) {
			t.Fatalf("err = %v, want ErrWrongKey", err)
		}
		if r != nil {
			t.Error("non-nil Reader on error")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := Open(filepath.Join(t.TempDir(), "nope.db"), key); err == nil {
			t.Fatal("no error")
		}
	})

	full, err := os.ReadFile(tFixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 15, 16, 17, 100, 4016, 4095} {
		t.Run(fmt.Sprintf("truncated %d", n), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "short.db")
			if err := os.WriteFile(p, full[:n], 0o600); err != nil {
				t.Fatal(err)
			}
			r, err := Open(p, key)
			if err == nil {
				r.Close() //nolint:errcheck
				t.Fatalf("%d bytes: no error", n)
			}
		})
	}

	// Key lengths other than 32 are not specified; they must not panic.
	for _, k := range [][]byte{nil, key[:16], key[:31], append(bytes.Clone(key), 0)} {
		r, err := Open(tFixture, k)
		if err == nil {
			r.Close() //nolint:errcheck
		}
	}
}

// T3: page 1 tampering is caught at Open.
func TestTamperPage1(t *testing.T) {
	for _, tc := range []struct {
		name string
		off  int64
	}{
		{"salt", 3},
		{"header", 16},
		{"data", 2000},
		{"last data byte", tDataEnd - 1},
		{"iv", tDataEnd + 5},
		{"hmac", tDataEnd + 16 + 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tCopyFixture(t)
			tFlipByte(t, p, tc.off)
			r, err := Open(p, tKey(t))
			if !errors.Is(err, ErrWrongKey) {
				if err == nil {
					r.Close() //nolint:errcheck
				}
				t.Fatalf("err = %v, want ErrWrongKey", err)
			}
		})
	}
}

// T3: tampering with a later page gives *PageError on reads of that page only.
func TestTamperPage5(t *testing.T) {
	want := tRefPlaintext(t, tFixture, tKey(t))
	const pg5 = 4 * tPageSize

	for _, tc := range []struct {
		name string
		off  int64
	}{
		{"data", pg5 + 100},
		{"first byte", pg5},
		{"iv", pg5 + tDataEnd + 1},
		{"hmac", pg5 + tPageSize - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tCopyFixture(t)
			tFlipByte(t, p, tc.off)
			r := tOpen(t, p)

			checkPageErr := func(err error) {
				t.Helper()
				var pe *PageError
				if !errors.As(err, &pe) {
					t.Fatalf("err = %v, want *PageError", err)
				}
				if pe.Pgno != 5 || pe.Frame != -1 {
					t.Fatalf("PageError = %+v, want Pgno 5, Frame -1", *pe)
				}
			}

			// Reads wholly inside page 5 return no data.
			for _, rd := range []struct{ off, n int64 }{
				{pg5, tPageSize}, {pg5 + 100, 1}, {pg5 + 2000, 500}, {pg5 + tPageSize - 1, 1},
			} {
				buf := make([]byte, rd.n)
				n, err := r.ReadAt(buf, rd.off)
				if n != 0 {
					t.Errorf("ReadAt(off %d, len %d): n = %d, want 0", rd.off, rd.n, n)
				}
				checkPageErr(err)
			}

			// A read from page 4 into page 5 stops at the boundary.
			buf := make([]byte, 200)
			off := int64(pg5 - 100)
			n, err := r.ReadAt(buf, off)
			checkPageErr(err)
			if n > 100 {
				t.Fatalf("n = %d, read past page 4 into page 5", n)
			}
			if !bytes.Equal(buf[:n], want[off:off+int64(n)]) {
				t.Error("page 4 bytes before the error are wrong")
			}

			// Other pages still read fine.
			for _, pgno := range []int64{1, 4, 6} {
				b := make([]byte, tPageSize)
				o := (pgno - 1) * tPageSize
				tReadAt(t, r, b, o)
				if !bytes.Equal(b, want[o:o+tPageSize]) {
					t.Errorf("page %d differs after tampering with page 5", pgno)
				}
			}
		})
	}
}

// T4
func TestReadAtSlices(t *testing.T) {
	r := tOpen(t, tFixture)
	full := tReadAll(t, r)
	size := int64(len(full))

	check := func(off, n int64) {
		t.Helper()
		p := make([]byte, n)
		tReadAt(t, r, p, off)
		if !bytes.Equal(p, full[off:off+n]) {
			t.Errorf("ReadAt(off %d, len %d) differs from full plaintext", off, n)
		}
	}

	for _, tc := range []struct{ off, n int64 }{
		{0, 0},
		{0, 1},
		{0, 100},
		{0, 16},
		{16, 4},
		{18, 2},
		{100, 4096},
		{100, 4096 * 3},
		{tPageSize - 1, 2},
		{tPageSize - 100, 200},
		{tDataEnd - 1, 100}, // across the reserved bytes
		{tPageSize, tPageSize},
		{4 * tPageSize, 8 * tPageSize},
		{size - 1, 1},
		{size - tPageSize, tPageSize},
		{size - 10, 10},
		{size, 0},
	} {
		check(tc.off, tc.n)
	}

	rng := rand.New(rand.NewPCG(1, 2))
	for range 500 {
		off := rng.Int64N(size)
		var n int64
		switch rng.IntN(3) {
		case 0:
			n = rng.Int64N(101)
		case 1:
			n = 100 + rng.Int64N(4097)
		default:
			n = rng.Int64N(3 * tPageSize)
		}
		check(off, min(n, size-off))
	}
}

// T4: reads past the end follow the io.ReaderAt contract.
func TestReadAtPastEnd(t *testing.T) {
	r := tOpen(t, tFixture)
	full := tReadAll(t, r)
	size := int64(len(full))

	p := make([]byte, 20)
	n, err := r.ReadAt(p, size-10)
	if n != 10 || err == nil {
		t.Fatalf("ReadAt(size-10, 20): n = %d, err = %v; want 10 and an error", n, err)
	}
	if !errors.Is(err, io.EOF) {
		t.Errorf("err = %v, want io.EOF", err)
	}
	if !bytes.Equal(p[:10], full[size-10:]) {
		t.Error("tail bytes differ")
	}

	for _, off := range []int64{size, size + 1, size + tPageSize*10} {
		n, err := r.ReadAt(make([]byte, 1), off)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("ReadAt(off %d): n = %d, err = %v; want 0, io.EOF", off, n, err)
		}
	}

	// Negative offsets: unspecified; must not panic or return data.
	if n, _ := r.ReadAt(make([]byte, 10), -1); n != 0 {
		t.Errorf("ReadAt(off -1): n = %d, want 0", n)
	}
}

type tFileInfo struct {
	size  int64
	mtime time.Time
	mode  os.FileMode
}

func tSnapshot(t testing.TB, dir string) map[string]tFileInfo {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]tFileInfo{}
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = tFileInfo{fi.Size(), fi.ModTime(), fi.Mode()}
	}
	return m
}

// T7
func TestNoWrites(t *testing.T) {
	p := tCopyFixture(t)
	dir := filepath.Dir(p)
	// A -wal next to the file must be ignored, not touched.
	if err := os.WriteFile(p+"-wal", bytes.Repeat([]byte{0xaa}, 4096+32), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, f := range []string{p, p + "-wal"} {
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}
	before := tSnapshot(t, dir)
	content, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	r, err := Open(p, tKey(t))
	if err != nil {
		t.Fatal(err)
	}
	full := tReadAll(t, r)
	if !bytes.Equal(full, tRefPlaintext(t, tFixture, tKey(t))) {
		t.Error("plaintext differs with a -wal present")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	after := tSnapshot(t, dir)
	if len(after) != len(before) {
		t.Errorf("dir entries: before %v, after %v", before, after)
	}
	for name, b := range before {
		a, ok := after[name]
		if !ok {
			t.Errorf("%s disappeared", name)
			continue
		}
		if a.size != b.size || !a.mtime.Equal(b.mtime) || a.mode != b.mode {
			t.Errorf("%s changed: before %+v, after %+v", name, b, a)
		}
	}
	now, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(now, content) {
		t.Error("database content changed")
	}
}

// T8
func FuzzReadAt(f *testing.F) {
	file, err := os.ReadFile(tFixture)
	if err != nil {
		f.Fatal(err)
	}
	key := tKey(f)
	size := int64(len(file))
	page1 := file[:tPageSize]
	rest := file[tPageSize:]

	// Seeds: data appended to a valid page 1 (keepPage1) or a whole file.
	f.Add(rest, true, int64(0), uint16(100))
	f.Add(rest, true, int64(tPageSize-10), uint16(4096))
	f.Add(rest[:tPageSize], true, int64(tPageSize), uint16(tPageSize))
	f.Add(rest[:100], true, int64(tPageSize+50), uint16(200))
	f.Add([]byte{}, true, int64(0), uint16(tPageSize))
	f.Add(file, false, int64(-1), uint16(10))
	f.Add(file, false, size-1, uint16(10))
	f.Add(file, false, size, uint16(1))
	f.Add(file, false, int64(math.MaxInt64), uint16(1))
	f.Add(file, false, int64(math.MaxInt64-100), uint16(4096))
	f.Add(file, false, int64(math.MinInt64), uint16(1))
	f.Add(file[:tPageSize+1], false, int64(tPageSize), uint16(10))
	f.Add(file[:5000], false, int64(0), uint16(65535))
	f.Add(bytes.Repeat([]byte{0}, 2*tPageSize), false, int64(0), uint16(100))

	f.Fuzz(func(t *testing.T, data []byte, keepPage1 bool, off int64, n uint16) {
		content := data
		if keepPage1 {
			content = append(bytes.Clone(page1), data...)
		}
		p := filepath.Join(t.TempDir(), "fuzz.db")
		if err := os.WriteFile(p, content, 0o600); err != nil {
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
