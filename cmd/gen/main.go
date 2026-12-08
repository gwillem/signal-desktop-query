//go:build cgo_sqlcipher

// gen builds a synthetic SQLCipher database shaped like Signal Desktop's
// (tables, columns and the main messages index), plus a config.json holding
// the database key encrypted the way Signal Desktop does on macOS.
package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jessevdk/go-flags"

	"github.com/gwillem/signal-desktop-query/internal/sigkey"
	"github.com/gwillem/signal-desktop-query/internal/sqldb"
)

var words = strings.Fields(`de het een en van ik je dat is niet op te met voor
zijn er maar om wat als bij nog ook dan wel heb kan morgen vandaag factuur offerte
klant meeting project planning lunch weekend vergadering deadline afspraak bestelling
levering budget contract team kantoor instagram post campagne foto video update`)

func sentence(r *mrand.Rand) string {
	n := 3 + r.Intn(25)
	b := make([]string, n)
	for i := range b {
		b[i] = words[r.Intn(len(words))]
	}
	return strings.Join(b, " ")
}

func main() {
	var o struct {
		Dir      string `long:"dir" default:"testdata/Signal" description:"output Signal data dir"`
		Messages int    `long:"messages" default:"1000000" description:"number of messages"`
		Convos   int    `long:"convos" default:"400" description:"number of conversations"`
		Password string `long:"password" default:"test-keychain-password" description:"simulated 'Signal Safe Storage' keychain password"`
		WALMsgs  int    `long:"wal-messages" description:"after the checkpoint, write this many more messages without checkpointing and save copies with a live WAL in <dir>/wal-committed and <dir>/wal-tail"`
	}
	if _, err := flags.Parse(&o); err != nil {
		os.Exit(2)
	}
	dir, nMsg, nConv, password := &o.Dir, &o.Messages, &o.Convos, &o.Password

	if err := os.MkdirAll(filepath.Join(*dir, "sql"), 0o755); err != nil {
		log.Fatal(err)
	}
	keyBytes := make([]byte, 32)
	_, err := rand.Read(keyBytes)
	must(err)
	key := hex.EncodeToString(keyBytes)

	enc, err := sigkey.Encrypt(*password, key, "v10", 1003)
	must(err)
	cfg, err := json.Marshal(map[string]any{"encryptedKey": enc})
	must(err)
	must(os.WriteFile(filepath.Join(*dir, "config.json"), cfg, 0o600))

	dbPath := filepath.Join(*dir, "sql", "db.sqlite")
	if err := os.Remove(dbPath); err != nil && !os.IsNotExist(err) {
		log.Fatal(err)
	}
	db, err := sqldb.Open(dbPath, key, false)
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range []string{
		`PRAGMA journal_mode = WAL`,
		`CREATE TABLE conversations (id STRING PRIMARY KEY ASC, json TEXT, active_at INTEGER, type STRING,
		  members TEXT, name TEXT, profileName TEXT, profileFamilyName TEXT, profileFullName TEXT,
		  e164 TEXT, serviceId TEXT, groupId TEXT, profileLastFetchedAt INTEGER)`,
		`CREATE TABLE messages (rowid INTEGER PRIMARY KEY ASC, id STRING UNIQUE, json TEXT,
		  readStatus INTEGER, expires_at INTEGER, sent_at INTEGER, schemaVersion INTEGER,
		  conversationId STRING, received_at INTEGER, source STRING, hasAttachments INTEGER,
		  hasFileAttachments INTEGER, hasVisualMediaAttachments INTEGER, expireTimer INTEGER,
		  expirationStartTimestamp INTEGER, type STRING, body TEXT, sourceServiceId TEXT,
		  isStory INTEGER DEFAULT 0, storyId STRING, timestamp INTEGER, serverTimestamp INTEGER,
		  seenStatus INTEGER)`,
		`CREATE INDEX messages_conversation ON messages (conversationId, isStory, storyId, received_at, sent_at)`,
		`CREATE INDEX messages_sent_at ON messages (sent_at)`,
		`CREATE TABLE sessions (id TEXT PRIMARY KEY, ourServiceId TEXT)`,
		// Newer-SQLite features Signal's schema uses (STRICT needs 3.37, ->> needs 3.38).
		`CREATE TABLE callLinks (roomId TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL) STRICT`,
		`ALTER TABLE messages ADD COLUMN isViewOnce INTEGER GENERATED ALWAYS AS (json ->> '$.isViewOnce')`,
	} {
		if _, err := db.Exec(s); err != nil {
			log.Fatalf("%s: %v", s, err)
		}
	}

	r := mrand.New(mrand.NewSource(1))
	tx, err := db.Begin()
	must(err)
	type conv struct {
		id, sid string
		group   bool
		members []string
	}
	convs := make([]conv, *nConv)
	cst, err := tx.Prepare(`INSERT INTO conversations (id, json, active_at, type, members, name, profileName, e164, serviceId) VALUES (?,?,?,?,?,?,?,?,?)`)
	must(err)
	for i := range convs {
		c := conv{id: fmt.Sprintf("conv-%04d", i), sid: fmt.Sprintf("sid-%04d", i)}
		c.group = i%8 == 0
		name := fmt.Sprintf("Contact %d", i)
		typ := "private"
		if c.group {
			typ, name = "group", fmt.Sprintf("Groep %d", i)
			for j := 0; j < 3+r.Intn(15); j++ {
				c.members = append(c.members, fmt.Sprintf("sid-%04d", r.Intn(*nConv)))
			}
		}
		convs[i] = c
		_, err := cst.Exec(c.id, `{"padding":"`+strings.Repeat("x", 800)+`"}`, 0, typ, strings.Join(c.members, " "), name, name, "+31600000000", c.sid)
		must(err)
	}
	must(tx.Commit())

	now := time.Now().UnixMilli()
	span := int64(5 * 365 * 24 * time.Hour / time.Millisecond)
	tx, err = db.Begin()
	must(err)
	mst, err := tx.Prepare(`INSERT INTO messages (id, json, sent_at, received_at, conversationId, type, body, sourceServiceId, isStory, storyId, hasAttachments, readStatus, seenStatus, timestamp, serverTimestamp, schemaVersion) VALUES (?,?,?,?,?,?,?,?,0,NULL,0,0,0,?,?,14)`)
	must(err)
	for i := 0; i < *nMsg; i++ {
		// Skew activity: a few chats get most messages.
		ci := int(float64(*nConv) * r.Float64() * r.Float64())
		c := convs[ci]
		ts := now - span + int64(i)*span/int64(*nMsg)
		typ, sid := "incoming", c.sid
		if r.Intn(3) == 0 {
			typ, sid = "outgoing", "sid-self"
		} else if c.group && len(c.members) > 0 {
			sid = c.members[r.Intn(len(c.members))]
		}
		body := sentence(r)
		js := `{"body":` + fmt.Sprintf("%q", body) + `,"attachments":[],"reactions":[],"padding":"` + strings.Repeat("y", 300+r.Intn(500)) + `"}`
		if _, err := mst.Exec(fmt.Sprintf("msg-%08d", i), js, ts, ts+500, c.id, typ, body, sid, ts, ts); err != nil {
			log.Fatal(err)
		}
		if i%100000 == 99999 {
			must(tx.Commit())
			tx, err = db.Begin()
			must(err)
			mst, err = tx.Prepare(`INSERT INTO messages (id, json, sent_at, received_at, conversationId, type, body, sourceServiceId, isStory, storyId, hasAttachments, readStatus, seenStatus, timestamp, serverTimestamp, schemaVersion) VALUES (?,?,?,?,?,?,?,?,0,NULL,0,0,0,?,?,14)`)
			must(err)
		}
	}
	must(tx.Commit())
	_, err = db.Exec(`INSERT INTO sessions VALUES ('s1','sid-self')`)
	must(err)
	_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	must(err)
	if o.WALMsgs > 0 {
		walSnapshots(db, *dir, convs[0].id, o.WALMsgs, now)
	}
	must(db.Close())
	st, err := os.Stat(dbPath)
	must(err)
	fmt.Printf("wrote %s (%.0f MB), %d messages, %d convos\n", dbPath, float64(st.Size())/1e6, *nMsg, *nConv)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// walSnapshots writes n messages that stay in the WAL and copies the database
// with its live WAL to dir/wal-committed. Then it starts a transaction large
// enough to spill uncommitted frames into the WAL, copies that state to
// dir/wal-tail and rolls back. Both copies hold nMsg+n committed messages.
func walSnapshots(db *sql.DB, dir, convID string, n int, now int64) {
	for _, q := range []string{`PRAGMA wal_autocheckpoint = 0`, `PRAGMA cache_size = 10`} {
		_, err := db.Exec(q)
		must(err)
	}
	insert := func(tx *sql.Tx, prefix string, count int) {
		st, err := tx.Prepare(`INSERT INTO messages (id, json, sent_at, received_at, conversationId, type, body, sourceServiceId, isStory, storyId, timestamp, schemaVersion) VALUES (?,'{}',?,?,?,'incoming',?,'sid-0001',0,NULL,?,14)`)
		must(err)
		for i := range count {
			ts := now + int64(i)
			_, err := st.Exec(fmt.Sprintf("%s-%07d", prefix, i), ts, ts, convID, prefix+" "+strings.Repeat("z", 1000), ts)
			must(err)
		}
	}
	tx, err := db.Begin()
	must(err)
	insert(tx, "walmsg", n)
	must(tx.Commit())
	snapshot(dir, "wal-committed")

	tx, err = db.Begin()
	must(err)
	insert(tx, "tailmsg", 300) // far more than cache_size pages: frames spill into the WAL
	snapshot(dir, "wal-tail")
	must(tx.Rollback())
}

// snapshot copies config.json, db.sqlite and db.sqlite-wal to dir/name.
func snapshot(dir, name string) {
	dst := filepath.Join(dir, name)
	must(os.MkdirAll(filepath.Join(dst, "sql"), 0o755))
	for _, f := range []string{"config.json", "sql/db.sqlite", "sql/db.sqlite-wal"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		must(err)
		must(os.WriteFile(filepath.Join(dst, f), b, 0o600))
	}
	st, err := os.Stat(filepath.Join(dst, "sql/db.sqlite-wal"))
	must(err)
	fmt.Printf("wrote %s (WAL %d bytes)\n", dst, st.Size())
}
