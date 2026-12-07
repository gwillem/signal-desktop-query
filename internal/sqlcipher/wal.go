package sqlcipher

import (
	"encoding/binary"
	"errors"
	"fmt"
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
	maxWAL       = 256 << 20
)

// wal holds the committed frames of a -wal file, read into memory at Open.
// SQLCipher's WAL checksums cover the encrypted pages, so the frames are
// validated here and decrypted like main-file pages.
type wal struct {
	data    []byte
	frames  map[uint32]int // pgno -> frame index, last committed frame wins
	dbPages uint32         // database size in pages after the last commit
}

// readWAL returns the committed frames of the WAL at path, or nil if there is
// no WAL, it is empty, its header is invalid or it holds no commit.
func readWAL(path string) (*wal, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Size() > maxWAL {
		return nil, fmt.Errorf("%s is %d MB; refusing a WAL over %d MB", path, st.Size()>>20, maxWAL>>20)
	}
	if st.Size() < walHeaderLen {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > maxWAL { // grew after the Stat
		return nil, fmt.Errorf("%s is over %d MB; refusing it", path, maxWAL>>20)
	}
	return parseWAL(data)
}

// parseWAL validates the header and frames as SQLite does (salts and the
// running checksum) and keeps the frames up to the last commit. It returns
// nil if there is no valid WAL. Like SQLite, it refuses a WAL whose header
// checksum is valid but whose version or page size it does not support.
func parseWAL(data []byte) (*wal, error) {
	if len(data) < walHeaderLen {
		return nil, nil
	}
	be := binary.BigEndian
	magic := be.Uint32(data[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return nil, nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	if magic == walMagicBE {
		order = binary.BigEndian
	}
	s1, s2 := walChecksum(order, 0, 0, data[:24])
	if s1 != be.Uint32(data[24:28]) || s2 != be.Uint32(data[28:32]) {
		return nil, nil
	}
	if v, ps := be.Uint32(data[4:8]), be.Uint32(data[8:12]); v != walVersion || ps != pageSize {
		return nil, fmt.Errorf("unsupported WAL (version %d, page size %d)", v, ps)
	}
	salt := data[16:24]

	w := &wal{data: data, frames: map[uint32]int{}}
	pending := map[uint32]int{}
	for i := 0; walHeaderLen+(i+1)*frameLen <= len(data); i++ {
		fh := data[walHeaderLen+i*frameLen:]
		pgno, nTruncate := be.Uint32(fh[0:4]), be.Uint32(fh[4:8])
		if pgno == 0 || string(fh[8:16]) != string(salt) {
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

// page returns the encrypted page of frame i.
func (w *wal) page(i int) []byte {
	o := walHeaderLen + i*frameLen + frameHdrLen
	return w.data[o : o+pageSize]
}
