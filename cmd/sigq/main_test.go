package main

import (
	"testing"
	"time"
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
