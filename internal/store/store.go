// Package store menyimpan event, alert, dan snapshot autorun di SQLite lokal.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	_ "modernc.org/sqlite"
)

type Store struct {
	db   *sql.DB
	path string
}

const schema = `
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  type TEXT NOT NULL,
  source TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  pid INTEGER NOT NULL DEFAULT 0,
  ppid INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  data TEXT NOT NULL DEFAULT '{}',
  simulated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  mitre TEXT NOT NULL DEFAULT '',
  tactic TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  event_id INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  pid INTEGER NOT NULL DEFAULT 0,
  process TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  note TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL DEFAULT 0,
  simulated INTEGER NOT NULL DEFAULT 0,
  incident_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);

CREATE TABLE IF NOT EXISTS autoruns (
  id TEXT PRIMARY KEY,
  location TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '',
  flagged INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL DEFAULT 0
);
`

func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(abs) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("schema: %w", err)
		}
	}
	return &Store{db: db, path: abs}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Path() string { return s.path }

// ---------- Events ----------

func (s *Store) InsertEvent(ev *model.Event) (int64, error) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.Data == nil {
		ev.Data = map[string]any{}
	}
	data, err := json.Marshal(ev.Data)
	if err != nil {
		data = []byte("{}")
	}
	res, err := s.db.Exec(`INSERT INTO events (ts, type, source, host, pid, ppid, summary, data, simulated) VALUES (?,?,?,?,?,?,?,?,?)`,
		ev.Time.UnixMilli(), ev.Type, ev.Source, ev.Host, ev.PID, ev.PPID, ev.Summary, string(data), boolInt(ev.Simulated))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	ev.ID = id
	return id, nil
}

type EventFilter struct {
	Limit  int
	Offset int
	Type   string
	Source string
	Query  string
}

func (s *Store) QueryEvents(f EventFilter) ([]model.Event, int, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	var where []string
	var args []any
	if f.Type != "" {
		where = append(where, "type = ?")
		args = append(args, f.Type)
	}
	if f.Source != "" {
		where = append(where, "source = ?")
		args = append(args, f.Source)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		// Data disimpan sebagai JSON, sehingga path Windows seperti C:\Windows
		// tersimpan dengan backslash ganda. Cocokkan bentuk mentah dan bentuk
		// yang sudah di-escape agar pencarian IOC tetap menemukan peristiwa.
		like := "%" + q + "%"
		esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(q)
		where = append(where, "(summary LIKE ? OR data LIKE ? OR data LIKE ? OR type LIKE ?)")
		args = append(args, like, "%"+esc+"%", like, like)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM events"+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qargs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, err := s.db.Query(`SELECT id, ts, type, source, host, pid, ppid, summary, data, simulated FROM events`+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.Event{}
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *ev)
	}
	return out, total, rows.Err()
}

func (s *Store) GetEvent(id int64) (*model.Event, error) {
	row := s.db.QueryRow(`SELECT id, ts, type, source, host, pid, ppid, summary, data, simulated FROM events WHERE id = ?`, id)
	ev, err := scanEvent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return ev, err
}

type scanner interface {
	Scan(dest ...any) error
}

func scanEvent(sc scanner) (*model.Event, error) {
	var ev model.Event
	var ts int64
	var data string
	var sim int
	if err := sc.Scan(&ev.ID, &ts, &ev.Type, &ev.Source, &ev.Host, &ev.PID, &ev.PPID, &ev.Summary, &data, &sim); err != nil {
		return nil, err
	}
	ev.Time = time.UnixMilli(ts)
	ev.Simulated = sim != 0
	ev.Data = map[string]any{}
	if data != "" && data != "{}" {
		_ = json.Unmarshal([]byte(data), &ev.Data)
	}
	return &ev, nil
}

// ---------- Alerts ----------

var ErrNotFound = errors.New("tidak ditemukan")

var ValidStatuses = map[string]bool{
	"open":           true,
	"ack":            true,
	"false_positive": true,
	"resolved":       true,
}

func (s *Store) InsertAlert(a *model.Alert) (int64, error) {
	if a.Time.IsZero() {
		a.Time = time.Now()
	}
	if a.Status == "" {
		a.Status = "open"
	}
	res, err := s.db.Exec(`INSERT INTO alerts (ts, rule_id, title, severity, mitre, tactic, description, event_id, summary, event_type, host, pid, process, status, note, updated_at, simulated, incident_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)`,
		a.Time.UnixMilli(), a.RuleID, a.Title, a.Severity, a.Mitre, a.Tactic, a.Description, a.EventID, a.Summary, a.EventType, a.Host, a.PID, a.Process, a.Status, a.Note, a.Time.UnixMilli(), boolInt(a.Simulated))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	a.ID = id
	inc, err := s.correlateAlert(a)
	if err != nil {
		return id, err
	}
	a.IncidentID = inc
	return id, nil
}

// correlateAlert menggabungkan alert baru ke insiden yang sudah ada bila:
//   - berasal dari PID yang sama, atau
//   - berasal dari nama proses yang sama, atau
//   - muncul dalam 60 detik dari alert lain pada host yang sama,
//
// dengan jendela pencarian 10 menit ke belakang/ke depan dan flag simulated yang sama.
// Bila tidak ada kandidat, alert menjadi insiden baru (incident_id = id alert).
func (s *Store) correlateAlert(a *model.Alert) (int64, error) {
	ts := a.Time.UnixMilli()
	rows, err := s.db.Query(`SELECT id, incident_id FROM alerts
		WHERE id <> ? AND simulated = ? AND host = ? AND ABS(ts - ?) <= 600000
		  AND ((? > 0 AND pid = ?) OR (? <> '' AND lower(process) = lower(?)) OR ABS(ts - ?) <= 60000)`,
		a.ID, boolInt(a.Simulated), a.Host, ts, a.PID, a.PID, a.Process, a.Process, ts)
	if err != nil {
		return 0, err
	}
	type cand struct {
		id  int64
		inc int64
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.inc); err != nil {
			rows.Close()
			return 0, err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	if len(cands) == 0 {
		if _, err := s.db.Exec(`UPDATE alerts SET incident_id = ? WHERE id = ?`, a.ID, a.ID); err != nil {
			return 0, err
		}
		return a.ID, nil
	}

	// Tentukan id insiden terkecil di antara semua kandidat, lalu gabungkan
	// seluruh insiden kandidat ke dalamnya.
	incSet := map[int64]bool{}
	minInc := int64(0)
	for _, c := range cands {
		inc := c.inc
		if inc == 0 {
			inc = c.id
		}
		incSet[inc] = true
		if minInc == 0 || inc < minInc {
			minInc = inc
		}
	}
	ids := make([]any, 0, len(incSet))
	ids = append(ids, minInc)
	placeholders := make([]string, 0, len(incSet))
	for inc := range incSet {
		if inc == minInc {
			continue
		}
		ids = append(ids, inc)
		placeholders = append(placeholders, "?")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE alerts SET incident_id = ? WHERE id = ?`, minInc, a.ID); err != nil {
		tx.Rollback()
		return 0, err
	}
	if len(placeholders) > 0 {
		q := `UPDATE alerts SET incident_id = ? WHERE incident_id IN (` + strings.Join(placeholders, ",") + `)`
		if _, err := tx.Exec(q, ids...); err != nil {
			tx.Rollback()
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return minInc, nil
}

type AlertFilter struct {
	Limit    int
	Offset   int
	Status   string
	Severity string
	Query    string
}

const alertCols = `id, ts, rule_id, title, severity, mitre, tactic, description, event_id, summary, event_type, host, pid, process, status, note, updated_at, simulated, incident_id`

func scanAlert(sc scanner) (*model.Alert, error) {
	var a model.Alert
	var ts, upd int64
	var sim int
	if err := sc.Scan(&a.ID, &ts, &a.RuleID, &a.Title, &a.Severity, &a.Mitre, &a.Tactic, &a.Description, &a.EventID, &a.Summary, &a.EventType, &a.Host, &a.PID, &a.Process, &a.Status, &a.Note, &upd, &sim, &a.IncidentID); err != nil {
		return nil, err
	}
	a.Time = time.UnixMilli(ts)
	if upd > 0 {
		a.UpdatedAt = time.UnixMilli(upd)
	}
	a.Simulated = sim != 0
	return &a, nil
}

func (s *Store) QueryAlerts(f AlertFilter) ([]model.Alert, int, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	var where []string
	var args []any
	if f.Status != "" && f.Status != "all" {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}
	if f.Severity != "" && f.Severity != "all" {
		where = append(where, "severity = ?")
		args = append(args, f.Severity)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		// Cari juga di peristiwa sumber alert agar indikator yang hanya ada di
		// data mentah (path, IP, command line, hash) ikut ditemukan.
		like := "%" + q + "%"
		esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(q)
		where = append(where, "(title LIKE ? OR summary LIKE ? OR rule_id LIKE ? OR process LIKE ? OR description LIKE ? OR mitre LIKE ? OR tactic LIKE ? OR host LIKE ? OR EXISTS (SELECT 1 FROM events e WHERE e.id = alerts.event_id AND (e.summary LIKE ? OR e.data LIKE ? OR e.data LIKE ?)))")
		args = append(args, like, like, like, like, like, like, like, like, like, "%"+esc+"%", like)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM alerts"+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qargs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, err := s.db.Query(`SELECT `+alertCols+` FROM alerts`+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *a)
	}
	return out, total, rows.Err()
}

func (s *Store) GetAlert(id int64) (*model.Alert, error) {
	row := s.db.QueryRow(`SELECT `+alertCols+` FROM alerts WHERE id = ?`, id)
	a, err := scanAlert(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if a.EventID > 0 {
		if ev, e := s.GetEvent(a.EventID); e == nil {
			a.Event = ev
		}
	}
	return a, nil
}

func (s *Store) UpdateAlertStatus(id int64, status, note string) (*model.Alert, error) {
	if !ValidStatuses[status] {
		return nil, fmt.Errorf("status %q tidak valid", status)
	}
	now := time.Now().UnixMilli()
	res, err := s.db.Exec(`UPDATE alerts SET status = ?, note = ?, updated_at = ? WHERE id = ?`, status, note, now, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetAlert(id)
}

type Counts struct {
	Status       map[string]int `json:"status"`
	SeverityAll  map[string]int `json:"severity_all"`
	SeverityOpen map[string]int `json:"severity_open"`
}

func (s *Store) Counts() (Counts, error) {
	c := Counts{Status: map[string]int{}, SeverityAll: map[string]int{}, SeverityOpen: map[string]int{}}
	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM alerts GROUP BY status`)
	if err != nil {
		return c, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return c, err
		}
		c.Status[k] = n
	}
	rows.Close()
	rows, err = s.db.Query(`SELECT severity, COUNT(*), SUM(CASE WHEN status IN ('open','ack') THEN 1 ELSE 0 END) FROM alerts GROUP BY severity`)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var all, open int
		if err := rows.Scan(&k, &all, &open); err != nil {
			return c, err
		}
		c.SeverityAll[k] = all
		c.SeverityOpen[k] = open
	}
	return c, rows.Err()
}

// ---------- Stats & activity ----------

type Stats struct {
	EventsTotal int64 `json:"events_total"`
	Events24h   int64 `json:"events_24h"`
	AlertsTotal int64 `json:"alerts_total"`
	Alerts24h   int64 `json:"alerts_24h"`
	OpenTotal   int64 `json:"open_total"`
	OpenHigh    int64 `json:"open_high"`
}

func (s *Store) Stats() (Stats, error) {
	var st Stats
	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END),0) FROM events`, cutoff).Scan(&st.EventsTotal, &st.Events24h); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status IN ('open','ack') AND severity IN ('high','critical') THEN 1 ELSE 0 END),0)
		FROM alerts`, cutoff).Scan(&st.AlertsTotal, &st.Alerts24h, &st.OpenTotal, &st.OpenHigh); err != nil {
		return st, err
	}
	return st, nil
}

type ActivityPoint struct {
	Time   int64  `json:"time"`
	Label  string `json:"label"`
	Events int64  `json:"events"`
	Alerts int64  `json:"alerts"`
}

func (s *Store) Activity(minutes int) ([]ActivityPoint, error) {
	if minutes <= 0 {
		minutes = 30
	}
	now := time.Now().Truncate(time.Minute)
	start := now.Add(-time.Duration(minutes-1) * time.Minute)
	ev := map[int64]int64{}
	al := map[int64]int64{}
	rows, err := s.db.Query(`SELECT ts/60000 AS b, COUNT(*) FROM events WHERE ts >= ? GROUP BY b`, start.UnixMilli())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b, n int64
		if err := rows.Scan(&b, &n); err != nil {
			rows.Close()
			return nil, err
		}
		ev[b] = n
	}
	rows.Close()
	rows, err = s.db.Query(`SELECT ts/60000 AS b, COUNT(*) FROM alerts WHERE ts >= ? GROUP BY b`, start.UnixMilli())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b, n int64
		if err := rows.Scan(&b, &n); err != nil {
			rows.Close()
			return nil, err
		}
		al[b] = n
	}
	rows.Close()
	out := make([]ActivityPoint, 0, minutes)
	for i := 0; i < minutes; i++ {
		t := start.Add(time.Duration(i) * time.Minute)
		b := t.Unix() / 60
		out = append(out, ActivityPoint{Time: t.UnixMilli(), Label: t.Local().Format("15:04"), Events: ev[b], Alerts: al[b]})
	}
	return out, nil
}

type RuleCount struct {
	RuleID   string `json:"rule_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

func (s *Store) TopRules(limit int) ([]RuleCount, error) {
	if limit <= 0 {
		limit = 6
	}
	rows, err := s.db.Query(`SELECT rule_id, title, severity, COUNT(*) AS c FROM alerts GROUP BY rule_id, title, severity ORDER BY c DESC, MAX(ts) DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleCount{}
	for rows.Next() {
		var r RuleCount
		if err := rows.Scan(&r.RuleID, &r.Title, &r.Severity, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- Autoruns ----------

func (s *Store) SaveAutoruns(items []model.Autorun) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM autoruns`); err != nil {
		tx.Rollback()
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO autoruns (id, location, name, command, flagged, reason, updated_at) VALUES (?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, a := range items {
		upd := a.UpdatedAt
		if upd.IsZero() {
			upd = time.Now()
		}
		if _, err := stmt.Exec(a.ID, a.Location, a.Name, a.Command, boolInt(a.Flagged), a.Reason, upd.UnixMilli()); err != nil {
			stmt.Close()
			tx.Rollback()
			return err
		}
	}
	stmt.Close()
	return tx.Commit()
}

func (s *Store) ListAutoruns() ([]model.Autorun, error) {
	rows, err := s.db.Query(`SELECT id, location, name, command, flagged, reason, updated_at FROM autoruns ORDER BY flagged DESC, location ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Autorun{}
	for rows.Next() {
		var a model.Autorun
		var fl int
		var upd int64
		if err := rows.Scan(&a.ID, &a.Location, &a.Name, &a.Command, &fl, &a.Reason, &upd); err != nil {
			return nil, err
		}
		a.Flagged = fl != 0
		a.UpdatedAt = time.UnixMilli(upd)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------- Incidents ----------

func alertSevRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func buildIncident(incID int64, alerts []model.Alert) model.Incident {
	inc := model.Incident{ID: incID, Severity: "low", Status: "closed"}
	if len(alerts) == 0 {
		return inc
	}
	// alerts harus sudah terurut naik berdasarkan waktu.
	inc.Start = alerts[0].Time
	inc.End = alerts[len(alerts)-1].Time
	inc.Alerts = alerts
	seenT, seenM, seenP := map[string]bool{}, map[string]bool{}, map[string]bool{}
	bestRank := -1
	anyAck := false
	for _, a := range alerts {
		inc.AlertCount++
		switch a.Status {
		case "open":
			inc.OpenCount++
		case "ack":
			inc.AckCount++
			anyAck = true
		}
		rank := alertSevRank(a.Severity)
		if rank > bestRank {
			bestRank = rank
			inc.Severity = a.Severity
			inc.Title = a.Title
		}
		if a.Tactic != "" && !seenT[a.Tactic] {
			seenT[a.Tactic] = true
			inc.Tactics = append(inc.Tactics, a.Tactic)
		}
		if a.Mitre != "" && !seenM[a.Mitre] {
			seenM[a.Mitre] = true
			inc.Mitres = append(inc.Mitres, a.Mitre)
		}
		if a.Process != "" && !seenP[strings.ToLower(a.Process)] {
			seenP[strings.ToLower(a.Process)] = true
			inc.Processes = append(inc.Processes, a.Process)
		}
	}
	switch {
	case inc.OpenCount > 0:
		inc.Status = "open"
	case anyAck:
		inc.Status = "ack"
	default:
		inc.Status = "closed"
	}
	inc.Simulated = alerts[0].Simulated
	return inc
}

// Incidents mengembalikan daftar insiden (tanpa detail alert) terbaru lebih dulu.
func (s *Store) Incidents(limit int) ([]model.Incident, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT COALESCE(NULLIF(incident_id,0), id) AS inc, MAX(ts) AS last
		FROM alerts GROUP BY inc ORDER BY last DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id, last int64
		if err := rows.Scan(&id, &last); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]model.Incident, 0, len(ids))
	for _, id := range ids {
		alerts, err := s.listIncidentAlerts(id, false)
		if err != nil {
			return nil, err
		}
		if len(alerts) == 0 {
			continue
		}
		inc := buildIncident(id, alerts)
		inc.Alerts = nil // daftar insiden ringkas; detail diambil lewat GetIncident
		out = append(out, inc)
	}
	return out, nil
}

// GetIncident mengembalikan satu insiden beserta seluruh alert dan event terkait.
func (s *Store) GetIncident(id int64) (*model.Incident, error) {
	alerts, err := s.listIncidentAlerts(id, true)
	if err != nil {
		return nil, err
	}
	if len(alerts) == 0 {
		return nil, ErrNotFound
	}
	inc := buildIncident(id, alerts)
	return &inc, nil
}

func (s *Store) listIncidentAlerts(incID int64, withEvent bool) ([]model.Alert, error) {
	rows, err := s.db.Query(`SELECT `+alertCols+` FROM alerts WHERE COALESCE(NULLIF(incident_id,0), id) = ? ORDER BY ts ASC, id ASC`, incID)
	if err != nil {
		return nil, err
	}
	var out []model.Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if withEvent {
		for i := range out {
			if out[i].EventID > 0 {
				if ev, err := s.GetEvent(out[i].EventID); err == nil {
					out[i].Event = ev
				}
			}
		}
	}
	return out, nil
}

// ---------- MITRE ----------

type MitreCount struct {
	Tactic string `json:"tactic"`
	Mitre  string `json:"mitre"`
	Count  int64  `json:"count"`
}

func (s *Store) MitreCounts() ([]MitreCount, error) {
	rows, err := s.db.Query(`SELECT tactic, mitre, COUNT(*) FROM alerts GROUP BY tactic, mitre ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MitreCount{}
	for rows.Next() {
		var c MitreCount
		if err := rows.Scan(&c.Tactic, &c.Mitre, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---------- Maintenance ----------

func (s *Store) Prune(retentionDays int) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 14
	}
	cutoff := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour).UnixMilli()
	r1, err := s.db.Exec(`DELETE FROM events WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	r2, err := s.db.Exec(`DELETE FROM alerts WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n1, _ := r1.RowsAffected()
	n2, _ := r2.RowsAffected()
	return n1 + n2, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
