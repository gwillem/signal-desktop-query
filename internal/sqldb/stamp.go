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

// TakeStamp returns the current Stamp of path and path+"-wal". A missing
// -wal file counts as empty.
func TakeStamp(path string) (Stamp, error) {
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
