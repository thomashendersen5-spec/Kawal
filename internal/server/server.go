// Package server menyediakan API JSON, dasbor web tertanam, dan laporan cetak
// untuk Kawal. Server hanya mendengarkan di localhost secara default.
package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	"github.com/thomashendersen5-spec/kawal/internal/rules"
	"github.com/thomashendersen5-spec/kawal/internal/store"
)

//go:embed web/*
var webFS embed.FS

// SimulationInfo adalah metadata skenario simulasi yang dikirim dari paket agen.
type SimulationInfo struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Technique   string `json:"technique,omitempty"`
}

// Options adalah konfigurasi pembuatan Server.
type Options struct {
	Version   string
	DataDir   string
	RulesDir  string
	SimInfos  []SimulationInfo
	Simulate  func(id string) error // nil = simulasi tidak tersedia (mode server saja)
	AutoPrune bool
	Logf      func(format string, args ...any)
}

// Server adalah gabungan API, dasbor, penyimpanan, dan mesin aturan.
type Server struct {
	store  *store.Store
	engine *rules.Engine
	opts   Options
	logf   func(format string, args ...any)

	started    time.Time
	mux        *http.ServeMux
	reportTmpl *template.Template

	mu     sync.RWMutex
	snap   *model.Snapshot
	snapAt time.Time

	pruneMu sync.Mutex
}

// New membuka database, memuat aturan, dan menyiapkan seluruh route HTTP.
func New(opts Options) (*Server, error) {
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.Version == "" {
		opts.Version = "0.0.0-dev"
	}
	if opts.DataDir == "" {
		return nil, fmt.Errorf("DataDir wajib diisi")
	}
	st, err := store.Open(filepath.Join(opts.DataDir, "kawal.db"))
	if err != nil {
		return nil, fmt.Errorf("membuka database: %w", err)
	}
	s := &Server{
		store:   st,
		engine:  rules.New(),
		opts:    opts,
		logf:    opts.Logf,
		started: time.Now(),
		mux:     http.NewServeMux(),
	}
	if _, err := s.engine.Reload(opts.RulesDir); err != nil {
		st.Close()
		return nil, fmt.Errorf("memuat aturan: %w", err)
	}
	tmpl, err := parseReportTemplate()
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("template laporan: %w", err)
	}
	s.reportTmpl = tmpl
	s.routes()
	return s, nil
}

// Handler mengembalikan http.Handler utama (API + dasbor).
func (s *Server) Handler() http.Handler { return s.mux }

// Close menutup database dengan aman.
func (s *Server) Close() error { return s.store.Close() }

// StorePath mengembalikan lokasi berkas SQLite (untuk logging/diagnostik).
func (s *Server) StorePath() string { return s.store.Path() }

// RuleCount mengembalikan jumlah aturan deteksi yang sedang termuat.
func (s *Server) RuleCount() int { return s.engine.Count() }

// Prune menghapus event dan alert yang lebih tua dari retentionDays.
func (s *Server) Prune(retentionDays int) (int64, error) {
	s.pruneMu.Lock()
	defer s.pruneMu.Unlock()
	return s.store.Prune(retentionDays)
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /{$}", s.handleIndex)
	m.HandleFunc("GET /app.css", s.serveAsset("web/app.css", "text/css; charset=utf-8"))
	m.HandleFunc("GET /app.js", s.serveAsset("web/app.js", "application/javascript; charset=utf-8"))
	m.HandleFunc("GET /favicon.svg", s.serveAsset("web/favicon.svg", "image/svg+xml"))
	m.HandleFunc("GET /report", s.handleReport)
	m.HandleFunc("GET /lab/slow/{name}", s.handleLabSlow)

	m.HandleFunc("GET /api/health", s.handleHealth)
	m.HandleFunc("POST /api/ingest", s.handleIngest)
	m.HandleFunc("GET /api/overview", s.handleOverview)
	m.HandleFunc("GET /api/events", s.handleEvents)
	m.HandleFunc("GET /api/alerts", s.handleAlerts)
	m.HandleFunc("GET /api/alerts/{id}", s.handleAlertDetail)
	m.HandleFunc("POST /api/alerts/{id}/status", s.handleAlertStatus)
	m.HandleFunc("GET /api/incidents", s.handleIncidents)
	m.HandleFunc("GET /api/incidents/{id}", s.handleIncidentDetail)
	m.HandleFunc("GET /api/processes", s.handleProcesses)
	m.HandleFunc("GET /api/connections", s.handleConnections)
	m.HandleFunc("GET /api/autoruns", s.handleAutoruns)
	m.HandleFunc("GET /api/rules", s.handleRules)
	m.HandleFunc("POST /api/rules/reload", s.handleRulesReload)
	m.HandleFunc("GET /api/mitre", s.handleMitre)
	m.HandleFunc("GET /api/search", s.handleSearch)
	m.HandleFunc("GET /api/simulations", s.handleSimulations)
	m.HandleFunc("POST /api/simulate", s.handleSimulate)
}

// ---------- util HTTP ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("body JSON kosong")
		}
		return fmt.Errorf("JSON tidak valid: %w", err)
	}
	return nil
}

func queryInt(r *http.Request, key string, def int) int {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("id tidak valid")
	}
	return id, nil
}

func (s *Server) serveAsset(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "dasbor tidak ditemukan", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}

// handleLabSlow adalah endpoint bantu simulasi certutil: mengirim header
// segera, menahan body ±2,5 detik, lalu menutup respons.
func (s *Server) handleLabSlow(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case <-time.After(2500 * time.Millisecond):
	case <-r.Context().Done():
		return
	}
	_, _ = fmt.Fprintf(w, "Kawal lab simulation: %s\n", name)
}

// ---------- host / snapshot ----------

func (s *Server) hostName() string {
	s.mu.RLock()
	snap := s.snap
	s.mu.RUnlock()
	if snap != nil && snap.Host != "" {
		return snap.Host
	}
	h, _ := os.Hostname()
	return h
}

func (s *Server) setSnapshot(snap *model.Snapshot) {
	if snap == nil {
		return
	}
	if snap.Time.IsZero() {
		snap.Time = time.Now()
	}
	if len(snap.Processes) > 5000 {
		snap.Processes = snap.Processes[:5000]
	}
	if len(snap.Connections) > 5000 {
		snap.Connections = snap.Connections[:5000]
	}
	s.mu.Lock()
	s.snap = snap
	s.snapAt = time.Now()
	s.mu.Unlock()
}

func (s *Server) getSnapshot() (*model.Snapshot, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap, s.snapAt
}

func (s *Server) agentConnected() bool {
	_, at := s.getSnapshot()
	return !at.IsZero() && time.Since(at) < 8*time.Second
}

func defaultCollectors() []model.CollectorInfo {
	return []model.CollectorInfo{
		{Name: "Proses", Status: "menunggu"},
		{Name: "Jaringan", Status: "menunggu"},
		{Name: "Autorun", Status: "menunggu"},
		{Name: "Integritas File", Status: "menunggu"},
	}
}

// ---------- health & overview ----------

type healthResponse struct {
	Status         string    `json:"status"`
	Version        string    `json:"version"`
	UptimeS        int64     `json:"uptime_s"`
	Rules          int       `json:"rules"`
	DBPath         string    `json:"db_path"`
	DataDir        string    `json:"data_dir"`
	Host           string    `json:"host"`
	OpenAlerts     int       `json:"open_alerts"`
	AgentConnected bool      `json:"agent_connected"`
	SnapshotAt     time.Time `json:"snapshot_at"`
	SimAvailable   bool      `json:"sim_available"`
	Now            time.Time `json:"now"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	_, open, err := s.store.QueryAlerts(store.AlertFilter{Status: "open", Limit: 1})
	if err != nil {
		open = 0
	}
	_, at := s.getSnapshot()
	writeJSON(w, http.StatusOK, healthResponse{
		Status:         "ok",
		Version:        s.opts.Version,
		UptimeS:        int64(time.Since(s.started).Seconds()),
		Rules:          s.engine.Count(),
		DBPath:         s.store.Path(),
		DataDir:        s.opts.DataDir,
		Host:           s.hostName(),
		OpenAlerts:     open,
		AgentConnected: s.agentConnected(),
		SnapshotAt:     at,
		SimAvailable:   s.opts.Simulate != nil,
		Now:            time.Now(),
	})
}

type mitreTechnique struct {
	Mitre  string   `json:"mitre"`
	Rules  int      `json:"rules"`
	Alerts int64    `json:"alerts"`
	Titles []string `json:"titles,omitempty"`
}

type mitreTactic struct {
	Tactic     string           `json:"tactic"`
	Rules      int              `json:"rules"`
	Alerts     int64            `json:"alerts"`
	Techniques []mitreTechnique `json:"techniques"`
}

var tacticOrder = []string{
	"Reconnaissance", "Resource Development", "Initial Access", "Execution",
	"Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
	"Discovery", "Lateral Movement", "Collection", "Command and Control",
	"Exfiltration", "Impact", "Lainnya",
}

func tacticRank(t string) int {
	for i, o := range tacticOrder {
		if strings.EqualFold(o, t) {
			return i
		}
	}
	return len(tacticOrder) - 1
}

func (s *Server) mitreData() []mitreTactic {
	ruleList := s.engine.List()
	type tmap struct {
		rules      int
		titles     []string
		techniques map[string]*mitreTechnique
	}
	byTactic := map[string]*tmap{}
	for _, rl := range ruleList {
		tac := strings.TrimSpace(rl.Tactic)
		if tac == "" {
			tac = "Lainnya"
		}
		tm := byTactic[tac]
		if tm == nil {
			tm = &tmap{techniques: map[string]*mitreTechnique{}}
			byTactic[tac] = tm
		}
		tm.rules++
		key := strings.TrimSpace(rl.Mitre)
		if key == "" {
			key = "—"
		}
		tech := tm.techniques[key]
		if tech == nil {
			tech = &mitreTechnique{Mitre: key}
			tm.techniques[key] = tech
		}
		tech.Rules++
		tech.Titles = append(tech.Titles, rl.Title)
	}

	counts, _ := s.store.MitreCounts()
	for _, c := range counts {
		tac := strings.TrimSpace(c.Tactic)
		if tac == "" {
			tac = "Lainnya"
		}
		tm := byTactic[tac]
		if tm == nil {
			tm = &tmap{techniques: map[string]*mitreTechnique{}}
			byTactic[tac] = tm
		}
		key := strings.TrimSpace(c.Mitre)
		if key == "" {
			key = "—"
		}
		tech := tm.techniques[key]
		if tech == nil {
			tech = &mitreTechnique{Mitre: key}
			tm.techniques[key] = tech
		}
		tech.Alerts += c.Count
	}

	out := make([]mitreTactic, 0, len(byTactic))
	for tac, tm := range byTactic {
		mt := mitreTactic{Tactic: tac, Rules: tm.rules}
		for _, tech := range tm.techniques {
			mt.Alerts += tech.Alerts
			tech.Titles = uniqueStrings(tech.Titles)
			mt.Techniques = append(mt.Techniques, *tech)
		}
		sort.Slice(mt.Techniques, func(i, j int) bool {
			if mt.Techniques[i].Alerts != mt.Techniques[j].Alerts {
				return mt.Techniques[i].Alerts > mt.Techniques[j].Alerts
			}
			return mt.Techniques[i].Mitre < mt.Techniques[j].Mitre
		})
		out = append(out, mt)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := tacticRank(out[i].Tactic), tacticRank(out[j].Tactic)
		if ri != rj {
			return ri < rj
		}
		return out[i].Tactic < out[j].Tactic
	})
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		k := strings.ToLower(strings.TrimSpace(s))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

type overviewResponse struct {
	Version        string                `json:"version"`
	Host           string                `json:"host"`
	StartedAt      time.Time             `json:"started_at"`
	Now            time.Time             `json:"now"`
	DataDir        string                `json:"data_dir"`
	RulesDir       string                `json:"rules_dir"`
	DBPath         string                `json:"db_path"`
	RulesCount     int                   `json:"rules_count"`
	CustomRules    int                   `json:"custom_rules"`
	Stats          store.Stats           `json:"stats"`
	Counts         store.Counts          `json:"counts"`
	Activity       []store.ActivityPoint `json:"activity"`
	TopRules       []store.RuleCount     `json:"top_rules"`
	RecentAlerts   []model.Alert         `json:"recent_alerts"`
	Collectors     []model.CollectorInfo `json:"collectors"`
	SnapshotAt     time.Time             `json:"snapshot_at"`
	AgentConnected bool                  `json:"agent_connected"`
	TopTactics     []mitreTactic         `json:"top_tactics"`
	SimAvailable   bool                  `json:"sim_available"`
	SimCount       int                   `json:"sim_count"`
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.Stats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, _ := s.store.Counts()
	activity, _ := s.store.Activity(30)
	topRules, _ := s.store.TopRules(6)
	recent, _, _ := s.store.QueryAlerts(store.AlertFilter{Limit: 6})
	snap, at := s.getSnapshot()
	collectors := defaultCollectors()
	if snap != nil && len(snap.Collectors) > 0 {
		collectors = snap.Collectors
	}
	ruleList := s.engine.List()
	custom := 0
	for _, rl := range ruleList {
		if !rl.Builtin {
			custom++
		}
	}
	tactics := s.mitreData()
	sort.SliceStable(tactics, func(i, j int) bool {
		if tactics[i].Alerts != tactics[j].Alerts {
			return tactics[i].Alerts > tactics[j].Alerts
		}
		return tactics[i].Rules > tactics[j].Rules
	})
	if len(tactics) > 6 {
		tactics = tactics[:6]
	}
	if recent == nil {
		recent = []model.Alert{}
	}
	writeJSON(w, http.StatusOK, overviewResponse{
		Version:        s.opts.Version,
		Host:           s.hostName(),
		StartedAt:      s.started,
		Now:            time.Now(),
		DataDir:        s.opts.DataDir,
		RulesDir:       s.opts.RulesDir,
		DBPath:         s.store.Path(),
		RulesCount:     len(ruleList),
		CustomRules:    custom,
		Stats:          stats,
		Counts:         counts,
		Activity:       activity,
		TopRules:       topRules,
		RecentAlerts:   recent,
		Collectors:     collectors,
		SnapshotAt:     at,
		AgentConnected: s.agentConnected(),
		TopTactics:     tactics,
		SimAvailable:   s.opts.Simulate != nil,
		SimCount:       len(s.opts.SimInfos),
	})
}

// ---------- ingest ----------

type ingestResponse struct {
	OK          bool `json:"ok"`
	EventsAdded int  `json:"events_added"`
	AlertsAdded int  `json:"alerts_added"`
	Snapshot    bool `json:"snapshot"`
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	var req model.IngestRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := ingestResponse{OK: true}
	if req.Snapshot != nil {
		s.setSnapshot(req.Snapshot)
		if req.Snapshot.Autoruns != nil {
			if err := s.store.SaveAutoruns(req.Snapshot.Autoruns); err != nil {
				s.logf("gagal menyimpan snapshot autorun: %v", err)
			}
		}
		resp.Snapshot = true
	}
	if len(req.Events) > 0 {
		if len(req.Events) > 1000 {
			req.Events = req.Events[:1000]
		}
		resp.EventsAdded, resp.AlertsAdded = s.ingestEvents(req.Events)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) ingestEvents(events []model.Event) (int, int) {
	inserted, alerts := 0, 0
	for i := range events {
		ev := events[i]
		if ev.Time.IsZero() {
			ev.Time = time.Now()
		}
		ev.Type = strings.ToLower(strings.TrimSpace(ev.Type))
		ev.Source = strings.ToLower(strings.TrimSpace(ev.Source))
		if ev.Type == "" {
			continue
		}
		if ev.Data == nil {
			ev.Data = map[string]any{}
		}
		if ev.Host == "" {
			ev.Host = s.hostName()
		}
		if _, err := s.store.InsertEvent(&ev); err != nil {
			s.logf("gagal menyimpan event %s: %v", ev.Type, err)
			continue
		}
		inserted++
		if isBaselineEvent(&ev) {
			continue
		}
		for _, m := range s.engine.Match(&ev) {
			a := model.Alert{
				Time:        ev.Time,
				RuleID:      m.Meta.ID,
				Title:       m.Meta.Title,
				Severity:    m.Meta.Severity,
				Mitre:       m.Meta.Mitre,
				Tactic:      m.Meta.Tactic,
				Description: m.Meta.Description,
				EventID:     ev.ID,
				Summary:     ev.Summary,
				EventType:   ev.Type,
				Host:        ev.Host,
				PID:         ev.PID,
				Process:     eventProcessName(&ev),
				Status:      "open",
				Simulated:   ev.Simulated,
			}
			if _, err := s.store.InsertAlert(&a); err != nil {
				s.logf("gagal menyimpan alert %s: %v", m.Meta.ID, err)
				continue
			}
			alerts++
		}
	}
	return inserted, alerts
}

// isBaselineEvent melaporkan event hasil pemindaian awal (proses/autorun yang
// sudah ada sebelum agen mulai). Event ini tetap disimpan untuk pencarian dan
// audit, tetapi tidak dievaluasi aturan agar setiap restart atau login Windows
// tidak memicu alert ganda untuk proses/entri yang sama.
func isBaselineEvent(ev *model.Event) bool {
	for _, section := range []string{"process", "autorun"} {
		m, ok := ev.Data[section].(map[string]any)
		if !ok {
			continue
		}
		if initial, ok := m["initial"].(bool); ok && initial {
			return true
		}
	}
	return false
}

func eventProcessName(ev *model.Event) string {
	get := func(section, key string) string {
		m, ok := ev.Data[section].(map[string]any)
		if !ok {
			return ""
		}
		if v, ok := m[key].(string); ok {
			return v
		}
		return ""
	}
	if n := get("process", "name"); n != "" {
		return n
	}
	if n := get("autorun", "name"); n != "" {
		return n
	}
	if n := get("file", "name"); n != "" {
		return n
	}
	return ""
}

// ---------- events / alerts / incidents ----------

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.EventFilter{
		Limit:  queryInt(r, "limit", 50),
		Offset: queryInt(r, "offset", 0),
		Type:   strings.ToLower(strings.TrimSpace(q.Get("type"))),
		Source: strings.ToLower(strings.TrimSpace(q.Get("source"))),
		Query:  strings.TrimSpace(q.Get("q")),
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	events, total, err := s.store.QueryEvents(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
	})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AlertFilter{
		Limit:    queryInt(r, "limit", 50),
		Offset:   queryInt(r, "offset", 0),
		Status:   strings.ToLower(strings.TrimSpace(q.Get("status"))),
		Severity: strings.ToLower(strings.TrimSpace(q.Get("severity"))),
		Query:    strings.TrimSpace(q.Get("q")),
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	alerts, total, err := s.store.QueryAlerts(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": alerts,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
	})
}

func (s *Server) handleAlertDetail(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := s.store.GetAlert(id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "alert tidak ditemukan")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleAlertStatus(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Note) > 1000 {
		req.Note = req.Note[:1000]
	}
	if !store.ValidStatuses[req.Status] {
		writeErr(w, http.StatusBadRequest, "status harus salah satu dari: open, ack, false_positive, resolved")
		return
	}
	a, err := s.store.UpdateAlertStatus(id, req.Status, req.Note)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "alert tidak ditemukan")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 30)
	incidents, err := s.store.Incidents(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	open := 0
	for i := range incidents {
		if incidents[i].Status == "open" {
			open++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incidents":  incidents,
		"total":      len(incidents),
		"open_count": open,
	})
}

func (s *Server) handleIncidentDetail(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	inc, err := s.store.GetIncident(id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "insiden tidak ditemukan")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

// ---------- snapshot views ----------

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	snap, at := s.getSnapshot()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	items := []model.ProcessInfo{}
	host := s.hostName()
	if snap != nil {
		if snap.Host != "" {
			host = snap.Host
		}
		for _, p := range snap.Processes {
			if q != "" && !strings.Contains(strings.ToLower(p.Name+" "+p.Path+" "+p.Cmdline+" "+p.Parent), q) && !strings.Contains(strconv.Itoa(p.PID), q) {
				continue
			}
			items = append(items, p)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"time":         at,
		"host":         host,
		"processes":    items,
		"total":        len(items),
		"has_snapshot": snap != nil,
	})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	snap, at := s.getSnapshot()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	state := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	items := []model.ConnInfo{}
	host := s.hostName()
	listenCount, estCount := 0, 0
	if snap != nil {
		if snap.Host != "" {
			host = snap.Host
		}
		for _, c := range snap.Connections {
			if c.State == "LISTEN" {
				listenCount++
			} else {
				estCount++
			}
			if state == "listen" && c.State != "LISTEN" {
				continue
			}
			if state == "established" && c.State == "LISTEN" {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(c.Process+" "+c.LocalIP+" "+c.RemoteIP+" "+c.State+" "+c.Proto), q) && !strings.Contains(strconv.Itoa(c.PID), q) && !strings.Contains(strconv.Itoa(c.RemotePort), q) {
				continue
			}
			items = append(items, c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"time":         at,
		"host":         host,
		"connections":  items,
		"total":        len(items),
		"listen_count": listenCount,
		"est_count":    estCount,
		"has_snapshot": snap != nil,
	})
}

func (s *Server) handleAutoruns(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAutoruns()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	flagged := 0
	for _, a := range items {
		if a.Flagged {
			flagged++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"autoruns": items,
		"total":    len(items),
		"flagged":  flagged,
	})
}

// ---------- rules / MITRE ----------

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	list := s.engine.List()
	custom := 0
	for _, rl := range list {
		if !rl.Builtin {
			custom++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":        list,
		"count":        len(list),
		"custom_count": custom,
		"rules_dir":    s.opts.RulesDir,
	})
}

func (s *Server) handleRulesReload(w http.ResponseWriter, r *http.Request) {
	n, err := s.engine.Reload(s.opts.RulesDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": n})
}

func (s *Server) handleMitre(w http.ResponseWriter, r *http.Request) {
	tactics := s.mitreData()
	techCount := 0
	alertTotal := int64(0)
	for _, t := range tactics {
		for _, tech := range t.Techniques {
			if tech.Mitre != "—" {
				techCount++
			}
		}
		alertTotal += t.Alerts
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tactics":          tactics,
		"total_techniques": techCount,
		"total_rules":      s.engine.Count(),
		"total_alerts":     alertTotal,
	})
}

// ---------- search ----------

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := queryInt(r, "limit", 40)
	if limit <= 0 || limit > 200 {
		limit = 40
	}
	if q == "" {
		writeErr(w, http.StatusBadRequest, "parameter q wajib diisi")
		return
	}
	if len([]rune(q)) > 200 {
		q = string([]rune(q)[:200])
	}
	events, evTotal, err := s.store.QueryEvents(store.EventFilter{Query: q, Limit: limit})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	alerts, alTotal, err := s.store.QueryAlerts(store.AlertFilter{Query: q, Status: "all", Limit: limit})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"query":        q,
		"kind":         classifyQuery(q),
		"events":       events,
		"events_total": evTotal,
		"alerts":       alerts,
		"alerts_total": alTotal,
		"limit":        limit,
	})
}

func classifyQuery(q string) string {
	lq := strings.ToLower(strings.TrimSpace(q))
	isHex := len(lq) == 32 || len(lq) == 40 || len(lq) == 64
	if isHex {
		for _, c := range lq {
			if !strings.ContainsRune("0123456789abcdef", c) {
				isHex = false
				break
			}
		}
		if isHex {
			return "hash"
		}
	}
	parts := strings.Split(lq, ".")
	allNum := len(parts) == 4
	if allNum {
		for _, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 {
				allNum = false
				break
			}
		}
	}
	if allNum {
		return "ip"
	}
	if strings.Contains(lq, "://") || (!strings.ContainsAny(lq, " \t") && strings.Contains(lq, ".")) {
		return "domain"
	}
	if strings.ContainsAny(lq, `\/`) {
		return "path"
	}
	return "kata kunci"
}

// ---------- simulasi ----------

func (s *Server) handleSimulations(w http.ResponseWriter, r *http.Request) {
	list := s.opts.SimInfos
	if list == nil {
		list = []SimulationInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":   s.opts.Simulate != nil,
		"simulations": list,
	})
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if s.opts.Simulate == nil {
		writeErr(w, http.StatusConflict, "simulasi hanya tersedia pada mode all-in-one (kawal run); server ini berjalan tanpa agen")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	found := false
	for _, sim := range s.opts.SimInfos {
		if sim.ID == req.ID {
			found = true
			break
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, "skenario simulasi tidak ditemukan")
		return
	}
	if err := s.opts.Simulate(req.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.logf("simulasi dijalankan: %s", req.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      req.ID,
		"message": "Simulasi dimulai. Artefak akan dibersihkan otomatis; pantau Alert atau Insiden dalam beberapa detik.",
	})
}
