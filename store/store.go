// Package store keeps settings, results and history, in SQLite.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"hullcheck/model"
)

// Store is the database.
type Store struct {
	db  *sql.DB
	rev atomic.Int64
}

// Change is a container that moved to another image.
type Change struct{ Name, OldImage, NewImage string }

// Open opens or creates the database.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Rev changes with every change to the data.
func (s *Store) Rev() int64 { return s.rev.Load() }

func (s *Store) exec(q string, args ...any) error {
	_, err := s.db.Exec(q, args...)
	s.rev.Add(1)
	return err
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

// SaveContainers records Docker's current list and reports the containers
// that moved to another image. A container that is gone is remembered, so an
// update that removes and creates it again is still seen as a change.
func (s *Store) SaveContainers(cs []model.Container, at time.Time) ([]Change, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE container SET gone_at = ? WHERE gone_at = 0`, unix(at)); err != nil {
		return nil, err
	}
	var changes []Change
	for _, c := range cs {
		var ref, image, prev string
		var changed int64
		err := tx.QueryRow(`SELECT ref, image_id, prev_image, changed_at FROM container WHERE name = ?`, c.Name).Scan(&ref, &image, &prev, &changed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if strings.HasPrefix(c.Ref, "sha256:") {
			c.Ref = "" // the name now belongs to a newer image; keep what it was
			if image == c.ImageID {
				c.Ref = ref
			}
		}
		if image != "" && image != c.ImageID {
			changes = append(changes, Change{c.Name, image, c.ImageID})
			prev, changed = image, unix(at)
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO container (name, id, ref, image_id, state, prev_image, changed_at, gone_at) VALUES (?,?,?,?,?,?,?,0)`,
			c.Name, c.ID, c.Ref, c.ImageID, c.State, prev, changed); err != nil {
			return nil, err
		}
	}
	s.rev.Add(1)
	return changes, tx.Commit()
}

// Containers lists the containers that exist now, by name.
func (s *Store) Containers() ([]model.Container, error) {
	rows, err := s.db.Query(`SELECT name, id, ref, image_id, state, prev_image, changed_at FROM container WHERE gone_at = 0 ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Container
	for rows.Next() {
		var c model.Container
		var at int64
		if err := rows.Scan(&c.Name, &c.ID, &c.Ref, &c.ImageID, &c.State, &c.PrevImage, &at); err != nil {
			return nil, err
		}
		c.ChangedAt = fromUnix(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) putRec(table, id string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	col := "image_id"
	if table == "image" {
		col = "id"
	}
	return s.exec(`INSERT OR REPLACE INTO `+table+` (`+col+`, rec) VALUES (?, ?)`, id, string(b))
}

func (s *Store) getRec(table, id string, v any) (bool, error) {
	col := "image_id"
	if table == "image" {
		col = "id"
	}
	var rec string
	err := s.db.QueryRow(`SELECT rec FROM `+table+` WHERE `+col+` = ?`, id).Scan(&rec)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(rec), v)
}

// SaveImage records what Docker says about an image.
func (s *Store) SaveImage(i model.Image) error { return s.putRec("image", i.ID, i) }

// Image returns a recorded image.
func (s *Store) Image(id string) (i model.Image, ok bool, err error) {
	ok, err = s.getRec("image", id, &i)
	return
}

// SaveTestRun records a test run.
func (s *Store) SaveTestRun(r model.TestRun) error { return s.putRec("testrun", r.ImageID, r) }

// TestRun returns the last test run of an image.
func (s *Store) TestRun(imageID string) (r model.TestRun, ok bool, err error) {
	ok, err = s.getRec("testrun", imageID, &r)
	return
}

// SaveNewer records what is known about a newer image.
func (s *Store) SaveNewer(n model.Newer) error { return s.putRec("newer", n.ImageID, n) }

// SaveSmaller records what is known about a smaller edition of an image.
func (s *Store) SaveSmaller(n model.Smaller) error { return s.putRec("smaller", n.ImageID, n) }

// Smaller returns what is known about a smaller edition of an image.
func (s *Store) Smaller(imageID string) (n model.Smaller, ok bool, err error) {
	ok, err = s.getRec("smaller", imageID, &n)
	return
}

// Newer returns what is known about a newer image.
func (s *Store) Newer(imageID string) (n model.Newer, ok bool, err error) {
	ok, err = s.getRec("newer", imageID, &n)
	return
}

// SaveScan records a scan with its findings.
func (s *Store) SaveScan(sc model.Scan, fs []model.Finding) error {
	if fs == nil {
		fs = []model.Finding{}
	}
	rec, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	fb, err := json.Marshal(fs)
	if err != nil {
		return err
	}
	return s.exec(`INSERT OR REPLACE INTO scan (image_id, state, error, rec, findings, at) VALUES (?,?,?,?,?,?)`,
		sc.ImageID, sc.State, sc.Error, string(rec), string(fb), unix(sc.At))
}

// SaveState changes only the state of a scan; earlier findings stay.
func (s *Store) SaveState(imageID, state, msg string) error {
	return s.exec(`INSERT INTO scan (image_id, state, error) VALUES (?,?,?) ON CONFLICT(image_id) DO UPDATE SET state = excluded.state, error = excluded.error`, imageID, state, msg)
}

// Scan returns the state of an image's scan.
func (s *Store) Scan(imageID string) (sc model.Scan, ok bool, err error) {
	var state, msg, rec string
	var at int64
	err = s.db.QueryRow(`SELECT state, error, rec, at FROM scan WHERE image_id = ?`, imageID).Scan(&state, &msg, &rec, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return sc, false, nil
	}
	if err != nil {
		return sc, false, err
	}
	err = json.Unmarshal([]byte(rec), &sc)
	sc.ImageID, sc.State, sc.Error, sc.At = imageID, state, msg, fromUnix(at)
	return sc, true, err
}

// Findings returns what the last scan of an image found.
func (s *Store) Findings(imageID string) ([]model.Finding, error) {
	var b string
	err := s.db.QueryRow(`SELECT findings FROM scan WHERE image_id = ?`, imageID).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var fs []model.Finding
	return fs, json.Unmarshal([]byte(b), &fs)
}

// Accept hides a finding for one container until the given time (zero: for good).
func (s *Store) Accept(container, id string, until time.Time) error {
	return s.exec(`INSERT OR REPLACE INTO accepted (container, id, until) VALUES (?,?,?)`, container, id, unix(until))
}

// Unaccept shows the finding again.
func (s *Store) Unaccept(container, id string) error {
	return s.exec(`DELETE FROM accepted WHERE container = ? AND id = ?`, container, id)
}

// Accepted returns the findings accepted for a container at the given time.
func (s *Store) Accepted(container string, now time.Time) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT id FROM accepted WHERE container = ? AND (until = 0 OR until > ?)`, container, unix(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// AddEvent adds a line to the history.
func (s *Store) AddEvent(e model.Event) error {
	return s.exec(`INSERT INTO event (at, kind, container, text) VALUES (?,?,?,?)`, unix(e.At), e.Kind, e.Container, e.Text)
}

// Events returns the newest history lines first.
func (s *Store) Events(limit int) ([]model.Event, error) {
	rows, err := s.db.Query(`SELECT id, at, kind, container, text FROM event ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Container, &e.Text); err != nil {
			return nil, err
		}
		e.At = fromUnix(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Settings returns the settings; what was never changed has its default.
func (s *Store) Settings() (model.Settings, error) {
	g := model.Defaults()
	v, err := s.Get("settings")
	if err != nil || v == "" {
		return g, err
	}
	return g, json.Unmarshal([]byte(v), &g)
}

// SaveSettings stores the settings.
func (s *Store) SaveSettings(g model.Settings) error {
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	return s.Set("settings", string(b))
}

// Get returns a stored value, or "" when there is none.
func (s *Store) Get(k string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Set stores a value.
func (s *Store) Set(k, v string) error {
	return s.exec(`INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, k, v)
}

// Sent reports whether an alert was already sent.
func (s *Store) Sent(key string) bool {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM sent WHERE key = ?`, key).Scan(&n)
	return n > 0
}

// SentKeys returns all alerts that were sent.
func (s *Store) SentKeys() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT key FROM sent`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		m[k] = true
	}
	return m, rows.Err()
}

// MarkSent records alerts as sent.
func (s *Store) MarkSent(at time.Time, keys ...string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range keys {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO sent (key, at) VALUES (?, ?)`, k, unix(at)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Known are the names of all containers seen before, also of those that are
// gone for now.
func (s *Store) Known() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT name FROM container`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

// Unsend forgets a sent alert, so it can be sent again.
func (s *Store) Unsend(key string) error { return s.exec(`DELETE FROM sent WHERE key = ?`, key) }

// Prune removes history older than before, and scans of images that no
// container uses any more.
func (s *Store) Prune(before time.Time) error {
	b := unix(before)
	for _, q := range []string{
		`DELETE FROM event WHERE at < ?1`,
		`DELETE FROM container WHERE gone_at > 0 AND gone_at < ?1`,
		`DELETE FROM sent WHERE ?1 > 0 AND key LIKE '_|%|%' AND substr(key, 3, instr(substr(key, 3), '|') - 1) NOT IN (SELECT name FROM container)`,
		`UPDATE container SET prev_image = '' WHERE changed_at < ?1`,
		`DELETE FROM accepted WHERE until > 0 AND until < ?1`,
		`DELETE FROM scan WHERE at < ?1 AND image_id NOT LIKE 'newer:%' AND image_id NOT LIKE 'smaller:%' AND image_id NOT IN (SELECT image_id FROM container UNION SELECT prev_image FROM container)`,
		`DELETE FROM newer WHERE ?1 > 0 AND image_id NOT IN (SELECT image_id FROM container)`,
		`DELETE FROM scan WHERE ?1 > 0 AND image_id LIKE 'newer:%' AND image_id NOT IN (SELECT 'newer:' || json_extract(rec, '$.digest') FROM newer WHERE json_extract(rec, '$.digest') IS NOT NULL)`,
		`DELETE FROM smaller WHERE ?1 > 0 AND image_id NOT IN (SELECT image_id FROM container)`,
		`DELETE FROM scan WHERE ?1 > 0 AND image_id LIKE 'smaller:%' AND image_id NOT IN (SELECT 'smaller:' || json_extract(rec, '$.digest') FROM smaller WHERE json_extract(rec, '$.digest') IS NOT NULL)`,
		`DELETE FROM testrun WHERE ?1 > 0 AND image_id NOT IN (SELECT image_id FROM scan)`,
		`DELETE FROM image WHERE ?1 > 0 AND id NOT IN (SELECT image_id FROM container UNION SELECT prev_image FROM container)`,
	} {
		if err := s.exec(q, b); err != nil {
			return err
		}
	}
	return nil
}
