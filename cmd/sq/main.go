// sq: fast, read-only, on-demand queries against the Signal Desktop database.
//
//	sq chats  [filter] [--since 7d] [--until DATE] [--limit N]
//	sq read   --chat NAME [--since 7d] [--until DATE] [--limit N]
//	sq search TEXT [--chat NAME] [--since 30d] [--limit N]
//	sq version
//
// Output is compact text (one line per message) meant to be read by Claude.
package main

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jessevdk/go-flags"

	"github.com/gwillem/signal-desktop-query/internal/sigkey"
	"github.com/gwillem/signal-desktop-query/internal/sqldb"
)

const timeFmt = "2006-01-02 15:04"

// globalOpts are the options shared by all commands.
type globalOpts struct {
	Dir      string `long:"dir" description:"Signal Desktop data dir (env SIGNAL_DATA_DIR)"`
	Password string `long:"password" description:"keychain password (skips the keychain lookup)"`
	JSON     bool   `short:"j" long:"json" description:"JSON output"`
	Verbose  bool   `short:"v" long:"verbose" description:"log timings to stderr"`
}

// rangeOpts select a time window and a maximum number of results.
type rangeOpts struct {
	Since string `short:"s" long:"since" description:"from: 7d, 12h, 2w or 2026-12-01"`
	Until string `short:"u" long:"until" description:"until: same formats"`
	Limit int    `short:"n" long:"limit" description:"max results"`
}

func (r rangeOpts) window() (from, to int64, err error) {
	if from, err = parseWhen(r.Since); err != nil {
		return 0, 0, err
	}
	to, err = parseWhen(r.Until)
	return from, to, err
}

var opts globalOpts

type chatsCmd struct {
	rangeOpts
	Args struct {
		Filter []string `positional-arg-name:"filter"`
	} `positional-args:"yes"`
}

type readCmd struct {
	rangeOpts
	Chat string `short:"c" long:"chat" required:"yes" description:"chat name (exact or unique substring) or conversation id"`
}

type searchCmd struct {
	rangeOpts
	Chat string `short:"c" long:"chat" description:"limit to one chat"`
	Args struct {
		Text []string `positional-arg-name:"text" required:"1"`
	} `positional-args:"yes"`
}

type versionCmd struct{}

var start = time.Now()

// Command output goes here; runStable points them at buffers during a run.
var stdout, stderr io.Writer = os.Stdout, os.Stderr

const runTries = 3

// runStable runs run with buffered output and writes that output to stdout
// and stderr only if the database at path did not change during the run.
// Otherwise it runs again, at most runTries times. Signal may write or
// checkpoint at any time; the pure-Go backend reads db.sqlite directly, so a
// run that overlaps a write can see pages that do not belong together. An
// error from a run with an unchanged database (a PageError then means
// corruption) is returned at once.
func runStable(path string, stdout, stderr io.Writer, run func(o, e io.Writer) error) error {
	var lastErr error
	for range runTries {
		var o, e bytes.Buffer
		before, serr := sqldb.TakeStamp(path)
		err := run(&o, &e)
		if serr == nil {
			if after, aerr := sqldb.TakeStamp(path); aerr != nil || !before.Equal(after) {
				log.Printf("database changed during the run; retrying")
				lastErr = err
				continue
			}
		}
		if _, werr := o.WriteTo(stdout); werr != nil {
			return werr
		}
		if _, werr := e.WriteTo(stderr); werr != nil {
			return werr
		}
		return err
	}
	const msg = "the database kept changing while reading (Signal is writing); try again"
	if lastErr != nil {
		return fmt.Errorf("%s: %w", msg, lastErr)
	}
	return errors.New(msg)
}

func main() {
	opts.Dir = defaultDir()
	log.SetFlags(0)
	log.SetPrefix("sq: ")
	p := flags.NewParser(&opts, flags.Default)
	p.CommandHandler = func(cmd flags.Commander, args []string) error {
		if !opts.Verbose {
			log.SetOutput(io.Discard)
		}
		if cmd == nil {
			return nil
		}
		run := func(o, e io.Writer) error {
			stdout, stderr = o, e
			defer func() { stdout, stderr = os.Stdout, os.Stderr }()
			defer closeStore()
			return cmd.Execute(args)
		}
		var err error
		if sqldb.NeedsStableRun {
			err = runStable(filepath.Join(opts.Dir, "sql", "db.sqlite"), os.Stdout, os.Stderr, run)
		} else {
			err = run(os.Stdout, os.Stderr)
		}
		log.Printf("total: %v", time.Since(start).Round(time.Millisecond))
		return err
	}
	for _, c := range []struct {
		name, short string
		data        any
	}{
		{"chats", "List chats, most recently active first", &chatsCmd{}},
		{"read", "Print messages of one chat (oldest first; --limit N gives the newest N)", &readCmd{}},
		{"search", "Search message text, newest first (default --limit 50)", &searchCmd{}},
		{"version", "Print the sq, SQLite and SQLCipher versions", &versionCmd{}},
	} {
		if _, err := p.AddCommand(c.name, c.short, "", c.data); err != nil {
			panic(err)
		}
	}
	// flags.Default prints the error.
	if _, err := p.Parse(); err != nil {
		if fe, ok := errors.AsType[*flags.Error](err); ok {
			if fe.Type == flags.ErrHelp {
				os.Exit(0)
			}
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func defaultDir() string {
	if d := os.Getenv("SIGNAL_DATA_DIR"); d != "" {
		return d
	}
	// macOS: ~/Library/Application Support; Linux: $XDG_CONFIG_HOME or ~/.config.
	d, err := os.UserConfigDir()
	if err != nil {
		return "Signal"
	}
	return filepath.Join(d, "Signal")
}

var whenRE = regexp.MustCompile(`^(\d+)([hdw])$`)

// parseWhen accepts "7d", "12h", "2w" or an ISO date (2026-12-01) and returns Unix ms.
func parseWhen(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	if m := whenRE.FindStringSubmatch(s); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, err
		}
		unit := map[string]time.Duration{"h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
		return time.Now().Add(-time.Duration(n) * unit).UnixMilli(), nil
	}
	for _, layout := range []string{"2006-01-02", "2006-01-02T15:04", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t.UnixMilli(), nil
		}
	}
	return 0, fmt.Errorf("cannot parse time %q (use 7d, 12h, 2w or 2026-12-01)", s)
}

type store struct {
	db    *sql.DB
	names map[string]string // serviceId -> display name
	convs []conv
	byID  map[string]string // conversation id -> name
}

type conv struct {
	ID, Name, Type string
	ActiveAt       int64 // Unix ms of the last activity (conversations.active_at)
}

// keyResult caches the database key for the process.
type keyResult struct {
	key  string
	err  error
	done bool
}

var keyCache keyResult

// loadKey returns SIGNAL_DB_KEY, or the key from config.json and the keychain.
var loadKey = func() (string, error) {
	if key := os.Getenv("SIGNAL_DB_KEY"); key != "" {
		return key, nil
	}
	return sigkey.Get(opts.Dir, opts.Password)
}

// dbKey calls loadKey once: a keychain lookup may show a macOS prompt, and
// runStable may open the database several times.
func dbKey() (string, error) {
	if !keyCache.done {
		keyCache.key, keyCache.err = loadKey()
		keyCache.done = true
	}
	return keyCache.key, keyCache.err
}

func open() (*store, error) {
	key, err := dbKey()
	if err != nil {
		return nil, err
	}
	db, err := sqldb.Open(filepath.Join(opts.Dir, "sql", "db.sqlite"), key, true)
	if err != nil {
		return nil, err
	}
	s := &store{db: db, names: map[string]string{}, byID: map[string]string{}}
	opened = s // closeStore closes it, also if the rest of open fails
	if _, err := db.Exec("PRAGMA cache_size = -65536"); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id, COALESCE(name, profileFullName, profileName, e164, id), type,
		COALESCE(active_at, 0), COALESCE(serviceId, '') FROM conversations`)
	if err != nil {
		return nil, fmt.Errorf("reading conversations (wrong key?): %w", err)
	}
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var c conv
		var sid string
		if err := rows.Scan(&c.ID, &c.Name, &c.Type, &c.ActiveAt, &sid); err != nil {
			return nil, err
		}
		s.convs = append(s.convs, c)
		s.byID[c.ID] = c.Name
		if sid != "" && c.Type == "private" {
			s.names[sid] = c.Name
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var ourID string
	if db.QueryRow(`SELECT ourServiceId FROM sessions LIMIT 1`).Scan(&ourID) == nil {
		s.names[ourID] = "Ik"
	}
	log.Printf("open+key: %v", time.Since(start).Round(time.Millisecond))
	return s, nil
}

// opened is the store of the current run, closed by closeStore.
var opened *store

func closeStore() {
	if opened != nil {
		opened.db.Close() //nolint:errcheck
		opened = nil
	}
}

// selectChats returns the chats whose name contains filter (case-insensitive)
// and whose last activity falls in [from, to), newest first, at most limit.
// Zero from, to or limit means no bound.
func selectChats(convs []conv, filter string, from, to int64, limit int) []conv {
	filter = strings.ToLower(filter)
	var out []conv
	for _, c := range convs {
		if (filter != "" && !strings.Contains(strings.ToLower(c.Name), filter)) ||
			(from > 0 && c.ActiveAt < from) || (to > 0 && c.ActiveAt >= to) {
			continue
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b conv) int { return cmp.Compare(b.ActiveAt, a.ActiveAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *store) findChat(name string) (conv, error) {
	var exact, partial []conv
	q := strings.ToLower(name)
	for _, c := range s.convs {
		n := strings.ToLower(c.Name)
		if n == q || c.ID == name {
			exact = append(exact, c)
		} else if strings.Contains(n, q) {
			partial = append(partial, c)
		}
	}
	m := exact
	if len(m) == 0 {
		m = partial
	}
	switch {
	case len(m) == 1:
		return m[0], nil
	case len(m) == 0:
		return conv{}, fmt.Errorf("no chat matches %q", name)
	}
	var names []string
	for i, c := range m {
		if i == 10 {
			names = append(names, "…")
			break
		}
		names = append(names, fmt.Sprintf("%q (%s)", c.Name, c.ID))
	}
	return conv{}, fmt.Errorf("%d chats match %q: %s", len(m), name, strings.Join(names, ", "))
}

type msg struct {
	Chat   string `json:"chat"`
	Time   string `json:"time"`
	Sender string `json:"sender"`
	Body   string `json:"body"`
}

// query returns incoming and outgoing messages matching where. The shown time
// is sent_at: received_at is a counter in Signal Desktop and is far off for
// older messages.
func (s *store) query(where string, args []any, orderCol, order string, limit int) ([]msg, error) {
	q := `SELECT conversationId, sent_at, type, COALESCE(sourceServiceId, ''), COALESCE(body, '')
		FROM messages WHERE ` + where + ` AND type IN ('incoming', 'outgoing') ORDER BY ` + orderCol + ` ` + order
	if limit > 0 {
		q += " LIMIT " + strconv.Itoa(limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	out := []msg{}     // JSON [] instead of null when nothing matches
	for rows.Next() {
		var cid, typ, sid, body string
		var ts int64
		if err := rows.Scan(&cid, &ts, &typ, &sid, &body); err != nil {
			return nil, err
		}
		sender := s.names[sid]
		if typ == "outgoing" {
			sender = "Ik"
		} else if sender == "" {
			sender = sid
		}
		out = append(out, msg{s.byID[cid], time.UnixMilli(ts).Format(timeFmt), sender, body})
	}
	return out, rows.Err()
}

func printMsgs(ms []msg, withChat bool) error {
	if opts.JSON {
		return json.NewEncoder(stdout).Encode(ms)
	}
	for _, m := range ms {
		body := strings.ReplaceAll(m.Body, "\n", " ⏎ ")
		if withChat {
			body = "[" + m.Chat + "] " + m.Sender + ": " + body
		} else {
			body = m.Sender + ": " + body
		}
		if _, err := fmt.Fprintf(stdout, "%s %s\n", m.Time, body); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(stderr, "(%d berichten)\n", len(ms))
	return err
}

// Execute lists chats by last activity.
func (c *chatsCmd) Execute([]string) error {
	from, to, err := c.window()
	if err != nil {
		return err
	}
	s, err := open()
	if err != nil {
		return err
	}
	cs := selectChats(s.convs, strings.Join(c.Args.Filter, " "), from, to, c.Limit)
	if opts.JSON {
		type row struct {
			Active string `json:"active"`
			Type   string `json:"type"`
			Name   string `json:"name"`
			ID     string `json:"id"`
		}
		out := make([]row, 0, len(cs))
		for _, c := range cs {
			out = append(out, row{fmtActive(c.ActiveAt), c.Type, c.Name, c.ID})
		}
		return json.NewEncoder(stdout).Encode(out)
	}
	for _, c := range cs {
		if _, err := fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", fmtActive(c.ActiveAt), c.Type, c.Name, c.ID); err != nil {
			return err
		}
	}
	return nil
}

func fmtActive(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).Format(timeFmt)
}

// Execute prints the messages of one chat.
func (c *readCmd) Execute([]string) error {
	return runMessages(c.rangeOpts, c.Chat, "")
}

// Execute searches message bodies.
func (c *searchCmd) Execute([]string) error {
	if c.Limit == 0 {
		c.Limit = 50
	}
	return runMessages(c.rangeOpts, c.Chat, strings.Join(c.Args.Text, " "))
}

// sqVersion returns the module version that go install stamped, or
// "devel" for a local build without one.
func sqVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

// Execute prints the sq version and the linked library versions.
func (versionCmd) Execute([]string) error {
	s, err := open()
	if err != nil {
		return err
	}
	v, c, err := sqldb.Versions(s.db)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "sq %s, SQLite %s, SQLCipher %s\n", sqVersion(), v, c)
	return err
}

// runMessages implements read (text == "") and search.
func runMessages(r rangeOpts, chat, text string) error {
	from, to, err := r.window()
	if err != nil {
		return err
	}
	s, err := open()
	if err != nil {
		return err
	}
	var chatID string
	if chat != "" {
		c, err := s.findChat(chat)
		if err != nil {
			return err
		}
		chatID = c.ID
	}
	where, qa := buildWhere(chatID, text, from, to)
	order := "ASC"
	if text != "" || r.Limit > 0 {
		order = "DESC" // newest first; read prints them oldest first below
	}
	ms, err := s.query(where, qa, "sent_at", order, r.Limit)
	if err != nil {
		return err
	}
	if text == "" && order == "DESC" {
		slices.Reverse(ms)
	}
	return printMsgs(ms, chatID == "")
}

// buildWhere returns the WHERE clause and arguments for messages in chatID
// (all chats if empty) whose body contains text, sent in [from, to).
// It filters on sent_at: received_at is a counter in Signal Desktop, far off
// for older messages. Across all chats, sent_at walks the messages_receipt
// index newest-first, so a LIMIT stops the scan early.
func buildWhere(chatID, text string, from, to int64) (string, []any) {
	where, args := "isStory = 0 AND storyId IS NULL", []any{}
	if chatID != "" {
		where = "conversationId = ? AND " + where
		args = append(args, chatID)
	}
	if from > 0 {
		where += " AND sent_at >= ?"
		args = append(args, from)
	}
	if to > 0 {
		where += " AND sent_at < ?"
		args = append(args, to)
	}
	if text != "" {
		where += ` AND body LIKE ? ESCAPE '\'`
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text)+"%")
	}
	return where, args
}
