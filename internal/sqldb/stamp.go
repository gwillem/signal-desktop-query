package sqldb

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"time"
)

var hexKeyRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Stamp records size and mtime of a database file and its -wal file, to
// detect that Signal wrote to the database while sigq was reading it.
type Stamp struct {
	size, walSize   int64
	mtime, walMtime time.Time
}

// freshWrite: on filesystems with coarse mtimes, a write within this long of
// the previous one may leave the mtime unchanged.
const freshWrite = 20 * time.Millisecond

// TakeStamp returns the current Stamp of path and path+"-wal". A missing
// -wal file counts as empty. If either file was written less than
// freshWrite ago, it waits that long and stamps again, so a further write in
// the same mtime tick cannot go unnoticed.
func TakeStamp(path string) (Stamp, error) {
	s, err := takeStamp(path)
	if err != nil {
		return Stamp{}, err
	}
	if time.Since(s.mtime) < freshWrite || time.Since(s.walMtime) < freshWrite {
		time.Sleep(freshWrite)
		return takeStamp(path)
	}
	return s, nil
}

func takeStamp(path string) (Stamp, error) {
	st, err := os.Stat(path)
	if err != nil {
		return Stamp{}, err
	}
	s := Stamp{size: st.Size(), mtime: st.ModTime()}
	switch w, err := os.Stat(path + "-wal"); {
	case err == nil:
		s.walSize, s.walMtime = w.Size(), w.ModTime()
	case !errors.Is(err, fs.ErrNotExist):
		return Stamp{}, err
	}
	return s, nil
}

// Equal reports whether s and o describe unchanged files.
func (s Stamp) Equal(o Stamp) bool {
	return s.size == o.size && s.walSize == o.walSize && s.mtime.Equal(o.mtime) && s.walMtime.Equal(o.walMtime)
}
