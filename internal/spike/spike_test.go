//go:build spike

package spike

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha512"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/vfs/readervfs"

	"github.com/gwillem/signal-desktop-query/internal/sigkey"
)

const pageSize, reserve = 4096, 80

func TestRealPages(t *testing.T) {
	dir := filepath.Join(os.Getenv("HOME"), "Library/Application Support/Signal")
	khex, err := sigkey.Get(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(khex)
	f, err := os.Open(filepath.Join(dir, "sql", "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	nPages := st.Size() / pageSize
	t.Logf("file %d bytes, %d pages, remainder %d", st.Size(), nPages, st.Size()%pageSize)

	salt := make([]byte, 16)
	if _, err := f.ReadAt(salt, 0); err != nil {
		t.Fatal(err)
	}
	hsalt := make([]byte, 16)
	for i := range salt {
		hsalt[i] = salt[i] ^ 0x3a
	}
	hkey, err := pbkdf2.Key(sha512.New, string(key), hsalt, 2, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := aes.NewCipher(key)

	check := func(pg []byte, n uint32, le bool) ([]byte, bool) {
		off := 0
		if n == 1 {
			off = 16
		}
		end := pageSize - reserve
		iv, mac := pg[end:end+16], pg[end+16:end+16+64]
		h := hmac.New(sha512.New, hkey)
		h.Write(pg[off : end+16])
		var b [4]byte
		if le {
			binary.LittleEndian.PutUint32(b[:], n)
		} else {
			binary.BigEndian.PutUint32(b[:], n)
		}
		h.Write(b[:])
		ok := hmac.Equal(h.Sum(nil), mac)
		pt := make([]byte, end-off)
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, pg[off:end])
		return pt, ok
	}

	if os.Getenv("SPIKE_SQL") != "" {
		readervfs.Create("signal.db", &decReader{f: f, size: st.Size(), check: func(pg []byte, n uint32) ([]byte, bool) { return check(pg, n, true) }})
		db, err := sql.Open("sqlite3", "file:signal.db?vfs=reader")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for _, q := range []string{
			"SELECT sqlite_version()",
			"SELECT COUNT(*) FROM conversations",
			"SELECT COUNT(*) FROM messages",
			"SELECT name FROM conversations WHERE active_at > 0 ORDER BY active_at DESC LIMIT 1",
			"SELECT COUNT(*) FROM messages WHERE conversationId = (SELECT id FROM conversations ORDER BY active_at DESC LIMIT 1) AND isStory = 0 AND storyId IS NULL AND sent_at >= strftime('%s','now','-7 days')*1000",
			"SELECT COUNT(*) FROM messages WHERE body LIKE '%factuur%'",
			"PRAGMA quick_check",
		} {
			t0 := time.Now()
			var v string
			if err := db.QueryRow(q).Scan(&v); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			t.Logf("%-60.60s -> %s (%v)", q, v, time.Since(t0).Round(time.Millisecond))
		}
		return
	}
	pg := make([]byte, pageSize)
	f.ReadAt(pg, 0)
	pt, okLE := check(pg, 1, true)
	_, okBE := check(pg, 1, false)
	t.Logf("page 1 HMAC: LE=%v BE=%v", okLE, okBE)
	// pt starts at file offset 16: page size (2 bytes BE), write ver, read ver, reserved.
	t.Logf("page 1 header: pagesize=%d write=%d read=%d reserve=%d", binary.BigEndian.Uint16(pt[0:2]), pt[2], pt[3], pt[4])
	full := append([]byte("SQLite format 3\x00"), pt...)
	t.Logf("schema format=%d text-encoding=%d db-size-in-header=%d pages", binary.BigEndian.Uint32(full[44:48]), binary.BigEndian.Uint32(full[56:60]), binary.BigEndian.Uint32(full[28:32]))
	if !okLE {
		t.Fatal("page 1 HMAC failed")
	}

	// Every page.
	bad := 0
	for n := uint32(2); int64(n) <= nPages; n++ {
		if _, err := f.ReadAt(pg, int64(n-1)*pageSize); err != nil {
			t.Fatal(err)
		}
		if _, ok := check(pg, n, true); !ok {
			bad++
			if bad < 5 {
				t.Logf("page %d HMAC failed", n)
			}
		}
	}
	t.Logf("pages with bad HMAC: %d of %d (Signal is running, so a few could be mid-write)", bad, nPages)

	// WAL frames, if any.
	w, err := os.ReadFile(filepath.Join(dir, "sql", "db.sqlite-wal"))
	if err != nil || len(w) < 32 {
		t.Logf("WAL: %d bytes, nothing to check", len(w))
		return
	}
	t.Logf("WAL: %d bytes, magic %x, pagesize %d", len(w), w[0:4], binary.BigEndian.Uint32(w[8:12]))
	frames, okf := 0, 0
	for o := 32; o+24+pageSize <= len(w); o += 24 + pageSize {
		n := binary.BigEndian.Uint32(w[o : o+4])
		if _, ok := check(w[o+24:o+24+pageSize], n, true); ok {
			okf++
		}
		frames++
	}
	t.Logf("WAL frames: %d, HMAC ok: %d", frames, okf)
	_ = bytes.Equal
}

type decReader struct {
	f     *os.File
	size  int64
	check func(pg []byte, n uint32) ([]byte, bool)
}

func (r *decReader) Size() (int64, error) { return r.size, nil }

func (r *decReader) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		o := off + int64(n)
		pgno := uint32(o/pageSize) + 1
		pg := make([]byte, pageSize)
		if _, err := r.f.ReadAt(pg, int64(pgno-1)*pageSize); err != nil {
			return n, err
		}
		pt, ok := r.check(pg, pgno)
		if !ok {
			return n, fmt.Errorf("page %d: bad HMAC", pgno)
		}
		plain := make([]byte, pageSize)
		if pgno == 1 {
			copy(plain, "SQLite format 3\x00")
			copy(plain[16:], pt)
			plain[18], plain[19] = 1, 1 // WAL -> legacy, so SQLite never looks for -wal/-shm
		} else {
			copy(plain, pt)
		}
		n += copy(p[n:], plain[o%pageSize:])
	}
	return n, nil
}
