// Package sqlcipher reads a SQLCipher 4 database (default settings, as Signal
// Desktop uses them) in pure Go. A Reader serves the plaintext database file,
// with the committed frames of its -wal file applied, so SQLite (e.g. through
// ncruces readervfs) can open it as an immutable, unencrypted database
// without a WAL. It never writes.
package sqlcipher

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sync"
)

const (
	pageSize = 4096
	reserve  = 80 // IV (16) + HMAC-SHA512 (64)
	dataEnd  = pageSize - reserve
	saltLen  = 16
	header   = "SQLite format 3\x00"
)

// ErrWrongKey means page 1 failed the HMAC check or does not decrypt to a
// SQLCipher 4 header.
var ErrWrongKey = errors.New("cannot decrypt the database: wrong key or unsupported cipher settings")

// PageError reports a page whose HMAC does not match: the file is corrupt or
// changed while it was read.
type PageError struct {
	Pgno  uint32
	Frame int // WAL frame index, or -1 for the main file
}

// Error describes the page and where it was read from.
func (e *PageError) Error() string {
	if e.Frame >= 0 {
		return fmt.Sprintf("page %d (WAL frame %d) failed the HMAC check (corrupt, or changed while reading)", e.Pgno, e.Frame)
	}
	return fmt.Sprintf("page %d failed the HMAC check (corrupt, or changed while reading)", e.Pgno)
}

// Reader serves the decrypted database. It implements ioutil.SizeReaderAt.
// It is safe for concurrent use.
type Reader struct {
	f    *os.File
	size int64
	blk  cipher.Block
	wal  *wal // nil without committed frames

	mu  sync.Mutex // guards mac and buf
	mac hash.Hash
	buf [pageSize]byte
}

// Open reads the salt, derives the HMAC key and checks page 1. key is the
// 32-byte raw database key. It never writes.
func Open(path string, key []byte) (*Reader, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("key is %d bytes, want 32", len(key))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r, err := newReader(f, key)
	if err != nil {
		f.Close() //nolint:errcheck
		return nil, err
	}
	return r, nil
}

func newReader(f *os.File, key []byte) (*Reader, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < pageSize || st.Size()%pageSize != 0 {
		return nil, fmt.Errorf("%s: size %d is not a whole number of %d-byte pages", f.Name(), st.Size(), pageSize)
	}
	salt := make([]byte, saltLen)
	if _, err := f.ReadAt(salt, 0); err != nil {
		return nil, err
	}
	for i := range salt {
		salt[i] ^= 0x3a
	}
	hkey, err := pbkdf2.Key(sha512.New, string(key), salt, 2, 32)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	r := &Reader{f: f, size: st.Size(), blk: blk, mac: hmac.New(sha512.New, hkey)}
	if r.wal, err = readWAL(f.Name() + "-wal"); err != nil {
		return nil, err
	}
	if r.wal != nil {
		r.size = int64(r.wal.dbPages) * pageSize
	}
	ok := false
	defer func() {
		if !ok {
			r.wal.close() //nolint:errcheck
		}
	}()

	p1 := make([]byte, pageSize)
	if err := r.page(1, p1); err != nil {
		if pe, ok := errors.AsType[*PageError](err); ok {
			// Keep the PageError: callers can tell a damaged page 1 from a wrong key.
			return nil, fmt.Errorf("%w (%w)", ErrWrongKey, pe)
		}
		return nil, err
	}
	if binary.BigEndian.Uint16(p1[16:18]) != pageSize || p1[20] != reserve {
		return nil, ErrWrongKey
	}
	ok = true
	return r, nil
}

// page writes the plaintext of page pgno (1-based) into dst (pageSize bytes).
func (r *Reader) page(pgno uint32, dst []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, frame := r.buf[:], -1
	if fr, ok := r.wal.frame(pgno); ok {
		var err error
		if raw, err = r.wal.page(fr, pgno); err != nil {
			return err
		}
		frame = fr
	} else if _, err := r.f.ReadAt(raw, int64(pgno-1)*pageSize); err != nil {
		// A short read (the file shrank, or a page past its end that is not
		// in the WAL) must not reach SQLite: ncruces would serve zeros.
		if errors.Is(err, io.EOF) {
			return &PageError{Pgno: pgno, Frame: -1}
		}
		return err
	}
	off := 0
	if pgno == 1 {
		off = saltLen
	}
	iv, want := raw[dataEnd:dataEnd+16], raw[dataEnd+16:]
	r.mac.Reset()
	r.mac.Write(raw[off : dataEnd+16])
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], pgno)
	r.mac.Write(n[:])
	if !hmac.Equal(r.mac.Sum(nil), want) {
		return &PageError{Pgno: pgno, Frame: frame}
	}
	cipher.NewCBCDecrypter(r.blk, iv).CryptBlocks(dst[off:dataEnd], raw[off:dataEnd])
	clear(dst[dataEnd:])
	if pgno == 1 {
		copy(dst, header)
		dst[18], dst[19] = 1, 1 // WAL -> legacy: SQLite never looks for -wal or -shm
	}
	return nil
}

// ReadAt reads plaintext at any offset and length.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	var pg []byte
	n := 0
	for n < len(p) {
		o := off + int64(n)
		if o >= r.size {
			return n, io.EOF
		}
		pgno, in := uint32(o/pageSize)+1, int(o%pageSize)
		if in == 0 && len(p)-n >= pageSize {
			// Whole page: decrypt straight into p.
			if err := r.page(pgno, p[n:n+pageSize]); err != nil {
				return n, err
			}
			n += pageSize
			continue
		}
		if pg == nil {
			pg = make([]byte, pageSize)
		}
		if err := r.page(pgno, pg); err != nil {
			return n, err
		}
		n += copy(p[n:], pg[in:])
	}
	return n, nil
}

// Size returns the size of the database with the WAL applied: the main file's
// size, or the page count of the WAL's last commit.
func (r *Reader) Size() (int64, error) { return r.size, nil }

// Close closes the database and WAL files.
func (r *Reader) Close() error { return errors.Join(r.f.Close(), r.wal.close()) }
