package sqlcipher

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
)

const (
	walHeaderLen = 32
	frameHdrLen  = 24
	frameLen     = frameHdrLen + pageSize
	walMagicLE   = 0x377f0682 // checksums over little-endian words
	walMagicBE   = 0x377f0683 // checksums over big-endian words
	walVersion   = 3007000
)

// wal indexes the committed frames of a -wal file. Open reads the file once
// to check the checksums; pages are read again on demand. SQLCipher's WAL
// checksums cover the encrypted pages, so a page is checked by its HMAC like
// a main-file page, and its frame header must still carry the same pgno and
// salt (else the WAL was restarted after Open).
type wal struct {
	f       *os.File
	salt    [8]byte
	frames  map[uint32]int // pgno -> frame index, last committed frame wins
	dbPages uint32         // database size in pages after the last commit
	buf     [frameLen]byte // guarded by Reader.mu
}

// readWAL returns the committed frames of the WAL at path, or nil if there is
// no WAL, it is empty, its header is invalid or it holds no commit.
func readWAL(path string) (*wal, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	w, err := parseWAL(f)
	if w == nil {
		f.Close() //nolint:errcheck
	}
	return w, err
}

// parseWAL validates the header and frames as SQLite does (salts and the
// running checksum) and keeps the frames up to the last commit. It returns
// nil if there is no valid WAL. Like SQLite, it refuses a WAL whose header
// checksum is valid but whose version or page size it does not support.
func parseWAL(f *os.File) (*wal, error) {
	rd := bufio.NewReaderSize(f, 1<<20)
	var hdr [walHeaderLen]byte
	if _, err := io.ReadFull(rd, hdr[:]); err != nil {
		return nil, ignoreShort(err)
	}
	be := binary.BigEndian
	magic := be.Uint32(hdr[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return nil, nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	if magic == walMagicBE {
		order = binary.BigEndian
	}
	s1, s2 := walChecksum(order, 0, 0, hdr[:24])
	if s1 != be.Uint32(hdr[24:28]) || s2 != be.Uint32(hdr[28:32]) {
		return nil, nil
	}
	if v, ps := be.Uint32(hdr[4:8]), be.Uint32(hdr[8:12]); v != walVersion || ps != pageSize {
		return nil, fmt.Errorf("unsupported WAL (version %d, page size %d)", v, ps)
	}

	w := &wal{f: f, frames: map[uint32]int{}}
	copy(w.salt[:], hdr[16:24])
	pending := map[uint32]int{}
	fh := w.buf[:]
	for i := 0; ; i++ {
		if _, err := io.ReadFull(rd, fh); err != nil {
			if err = ignoreShort(err); err != nil {
				return nil, err
			}
			break
		}
		pgno, nTruncate := be.Uint32(fh[0:4]), be.Uint32(fh[4:8])
		if pgno == 0 || string(fh[8:16]) != string(w.salt[:]) {
			break
		}
		s1, s2 = walChecksum(order, s1, s2, fh[:8])
		s1, s2 = walChecksum(order, s1, s2, fh[frameHdrLen:frameLen])
		if s1 != be.Uint32(fh[16:20]) || s2 != be.Uint32(fh[20:24]) {
			break
		}
		pending[pgno] = i
		if nTruncate > 0 {
			maps.Copy(w.frames, pending)
			clear(pending)
			w.dbPages = nTruncate
		}
	}
	if w.dbPages == 0 {
		return nil, nil
	}
	for p := range w.frames {
		if p > w.dbPages {
			delete(w.frames, p) // truncated away by a later commit
		}
	}
	return w, nil
}

// ignoreShort treats a WAL that ends mid-header or mid-frame as ending there.
func ignoreShort(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}

// walChecksum is SQLite's walChecksumBytes: Fibonacci-weighted sums over
// 32-bit words. len(b) must be a multiple of 8.
func walChecksum(order binary.ByteOrder, s1, s2 uint32, b []byte) (uint32, uint32) {
	for i := 0; i+8 <= len(b); i += 8 {
		s1 += order.Uint32(b[i:]) + s2
		s2 += order.Uint32(b[i+4:]) + s1
	}
	return s1, s2
}

// frame returns the WAL frame index that holds pgno. w may be nil.
func (w *wal) frame(pgno uint32) (int, bool) {
	if w == nil {
		return 0, false
	}
	f, ok := w.frames[pgno]
	return f, ok
}

// page reads frame i, which must hold pgno, and returns its encrypted page.
// The caller holds Reader.mu.
func (w *wal) page(i int, pgno uint32) ([]byte, error) {
	if _, err := w.f.ReadAt(w.buf[:], walHeaderLen+int64(i)*frameLen); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &PageError{Pgno: pgno, Frame: i}
		}
		return nil, err
	}
	if binary.BigEndian.Uint32(w.buf[0:4]) != pgno || string(w.buf[8:16]) != string(w.salt[:]) {
		return nil, &PageError{Pgno: pgno, Frame: i}
	}
	return w.buf[frameHdrLen:], nil
}

// close closes the WAL file. w may be nil.
func (w *wal) close() error {
	if w == nil {
		return nil
	}
	return w.f.Close()
}
