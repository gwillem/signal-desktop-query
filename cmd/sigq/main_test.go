package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sigq/internal/sqlcipher"
)

func TestParseWhen(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		in   string
		want time.Time
	}{
		{"3d", now.Add(-72 * time.Hour)},
		{"12h", now.Add(-12 * time.Hour)},
		{"2w", now.Add(-14 * 24 * time.Hour)},
		{"2026-12-01", time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)},
	} {
		got, err := parseWhen(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if d := got - tc.want.UnixMilli(); d < -5000 || d > 5000 {
			t.Errorf("%s: got %d, want %d", tc.in, got, tc.want.UnixMilli())
		}
	}
	if v, err := parseWhen(""); err != nil || v != 0 {
		t.Errorf("empty: got %d, %v", v, err)
	}
	if _, err := parseWhen("yesterday"); err == nil {
		t.Error("want error for unparsable time")
	}
}

func TestSelectChats(t *testing.T) {
	convs := []conv{
		{ID: "a", Name: "Alice", ActiveAt: 100},
		{ID: "b", Name: "Bob", ActiveAt: 300},
		{ID: "c", Name: "Team Alpha", ActiveAt: 200},
		{ID: "d", Name: "Dormant", ActiveAt: 0},
	}
	ids := func(cs []conv) (s string) {
		for _, c := range cs {
			s += c.ID
		}
		return s
	}
	for _, tc := range []struct {
		name     string
		filter   string
		from, to int64
		limit    int
		want     string
	}{
		{"all, newest first", "", 0, 0, 0, "bcad"},
		{"since", "", 150, 0, 0, "bc"},
		{"until", "", 0, 250, 0, "cad"},
		{"filter is case-insensitive", "al", 0, 0, 0, "ca"},
		{"limit", "", 0, 0, 2, "bc"},
	} {
		if got := ids(selectChats(convs, tc.filter, tc.from, tc.to, tc.limit)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	if convs[0].ID != "a" {
		t.Error("selectChats must not reorder its input")
	}
}

func TestFindChat(t *testing.T) {
	s := &store{convs: []conv{
		{ID: "1", Name: "Team Alpha"},
		{ID: "2", Name: "Team Beta"},
		{ID: "3", Name: "Team"},
		{ID: "4", Name: "Bob"},
	}}
	for _, tc := range []struct{ in, want string }{
		{"team", "3"},  // exact match wins over substrings
		{"alpha", "1"}, // unique substring
		{"4", "4"},     // conversation id
	} {
		c, err := s.findChat(tc.in)
		if err != nil || c.ID != tc.want {
			t.Errorf("%q: got %q, %v; want %q", tc.in, c.ID, err, tc.want)
		}
	}
	for _, in := range []string{"eam ", "nobody"} {
		if _, err := s.findChat(in); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

func TestBuildWhere(t *testing.T) {
	where, args := buildWhere("conv-1", "50%", 100, 200)
	if strings.Contains(where, "received_at") {
		t.Errorf("received_at is a counter, not a time: %s", where)
	}
	for _, want := range []string{"conversationId = ?", "isStory = 0", "storyId IS NULL", "sent_at >= ?", "sent_at < ?", "body LIKE ?"} {
		if !strings.Contains(where, want) {
			t.Errorf("missing %q in %s", want, where)
		}
	}
	if len(args) != 4 || args[0] != "conv-1" || args[3] != `%50\%%` {
		t.Errorf("args: %#v", args)
	}
	// Story replies are excluded across all chats too.
	if where, _ := buildWhere("", "", 0, 0); !strings.Contains(where, "storyId IS NULL") || strings.Contains(where, "conversationId") {
		t.Errorf("global: %s", where)
	}
}

func TestRunStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch := func(n int) {
		if err := os.WriteFile(path, bytes.Repeat([]byte("y"), n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		changes  int // attempts that change the file
		pageErrs int // attempts that return a PageError
		wantRuns int
		wantOut  string
		wantErr  bool
	}{
		{"stable", 0, 0, 1, "out 1\n", false},
		{"changed once", 1, 0, 2, "out 2\n", false},
		{"page error once", 0, 1, 2, "out 2\n", false},
		{"always changing", 99, 0, 3, "", true},
	} {
		runs := 0
		var stdout, stderr bytes.Buffer
		err := runStable(path, &stdout, &stderr, func(o, e io.Writer) error {
			runs++
			fmt.Fprintf(o, "out %d\n", runs) //nolint:errcheck // bytes.Buffer
			fmt.Fprintf(e, "err %d\n", runs) //nolint:errcheck // bytes.Buffer
			if runs <= tc.changes {
				touch(runs + 1)
			}
			if runs <= tc.pageErrs {
				return &sqlcipher.PageError{Pgno: 7}
			}
			return nil
		})
		if (err != nil) != tc.wantErr || runs != tc.wantRuns || stdout.String() != tc.wantOut {
			t.Errorf("%s: err=%v runs=%d out=%q", tc.name, err, runs, stdout.String())
		}
		if !tc.wantErr && stderr.String() != fmt.Sprintf("err %d\n", runs) {
			t.Errorf("%s: stderr %q: only the last attempt's output may be printed", tc.name, stderr.String())
		}
	}
}

// If the database cannot be stamped after a run (e.g. replaced while
// reading), the output is not trusted: the command runs again.
func TestRunStableStampFailsAfter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	runs := 0
	var stdout, stderr bytes.Buffer
	err := runStable(path, &stdout, &stderr, func(o, e io.Writer) error {
		runs++
		switch runs {
		case 1:
			if err := os.Rename(path, path+".moved"); err != nil {
				t.Fatal(err)
			}
		case 2:
			if err := os.Rename(path+".moved", path); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(o, "out %d\n", runs) //nolint:errcheck // bytes.Buffer
		return nil
	})
	if err != nil || runs < 2 || stdout.String() == "out 1\n" {
		t.Errorf("err=%v runs=%d out=%q: want a retry after the failed stamp", err, runs, stdout.String())
	}
}
