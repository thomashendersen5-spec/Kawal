package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Event adalah satu kejadian telemetri yang dikirim agen ke server.
type Event struct {
	ID        int64          `json:"id"`
	Time      time.Time      `json:"time"`
	Type      string         `json:"type"`
	Source    string         `json:"source"`
	Host      string         `json:"host,omitempty"`
	PID       int            `json:"pid,omitempty"`
	PPID      int            `json:"ppid,omitempty"`
	Summary   string         `json:"summary"`
	Data      map[string]any `json:"data,omitempty"`
	Simulated bool           `json:"simulated,omitempty"`
}

// Alert adalah temuan dari aturan deteksi atas sebuah event.
type Alert struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	RuleID      string    `json:"rule_id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Mitre       string    `json:"mitre,omitempty"`
	Tactic      string    `json:"tactic,omitempty"`
	Description string    `json:"description,omitempty"`
	EventID     int64     `json:"event_id"`
	Summary     string    `json:"summary"`
	EventType   string    `json:"event_type"`
	Host        string    `json:"host,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Process     string    `json:"process,omitempty"`
	Status      string    `json:"status"`
	Note        string    `json:"note,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	Simulated   bool      `json:"simulated,omitempty"`
	IncidentID  int64     `json:"incident_id,omitempty"`
	Event       *Event    `json:"event,omitempty"`
}

// Incident adalah kumpulan alert yang dikorelasikan berdasarkan proses, PID,
// atau kedekatan waktu (lihat Store.InsertAlert).
type Incident struct {
	ID         int64     `json:"id"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Status     string    `json:"status"`
	AlertCount int       `json:"alert_count"`
	OpenCount  int       `json:"open_count"`
	AckCount   int       `json:"ack_count"`
	Simulated  bool      `json:"simulated,omitempty"`
	Tactics    []string  `json:"tactics,omitempty"`
	Mitres     []string  `json:"mitres,omitempty"`
	Processes  []string  `json:"processes,omitempty"`
	Alerts     []Alert   `json:"alerts,omitempty"`
}

// ProcessInfo adalah satu proses yang sedang berjalan (snapshot).
type ProcessInfo struct {
	PID     int      `json:"pid"`
	PPID    int      `json:"ppid"`
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Cmdline string   `json:"cmdline,omitempty"`
	Parent  string   `json:"parent,omitempty"`
	Flags   []string `json:"flags,omitempty"`
}

// ConnInfo adalah satu koneksi/port TCP pada snapshot.
type ConnInfo struct {
	Proto      string   `json:"proto"`
	LocalIP    string   `json:"local_ip"`
	LocalPort  int      `json:"local_port"`
	RemoteIP   string   `json:"remote_ip,omitempty"`
	RemotePort int      `json:"remote_port,omitempty"`
	State      string   `json:"state"`
	PID        int      `json:"pid"`
	Process    string   `json:"process,omitempty"`
	Flags      []string `json:"flags,omitempty"`
}

// CollectorInfo adalah status satu kolektor telemetri di agen.
type CollectorInfo struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Events int64  `json:"events,omitempty"`
}

// Snapshot adalah keadaan terkini yang dikirim agen secara berkala.
type Snapshot struct {
	Time        time.Time       `json:"time"`
	Host        string          `json:"host"`
	Processes   []ProcessInfo   `json:"processes"`
	Connections []ConnInfo      `json:"connections"`
	Autoruns    []Autorun       `json:"autoruns"`
	Collectors  []CollectorInfo `json:"collectors"`
}

// Autorun adalah satu entri mekanisme startup Windows.
type Autorun struct {
	ID        string    `json:"id"`
	Location  string    `json:"location"`
	Name      string    `json:"name"`
	Command   string    `json:"command"`
	Flagged   bool      `json:"flagged"`
	Reason    string    `json:"reason,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Simulation adalah metadata skenario simulasi serangan jinak.
type Simulation struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Technique   string `json:"technique,omitempty"`
}

// Rule adalah metadata aturan deteksi (untuk ditampilkan di API/UI).
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity"`
	Mitre       string   `json:"mitre,omitempty"`
	Tactic      string   `json:"tactic,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	EventType   string   `json:"event_type,omitempty"`
	Condition   string   `json:"condition"`
	Builtin     bool     `json:"builtin"`
}

// IngestRequest adalah payload POST /api/ingest dari agen.
type IngestRequest struct {
	Events   []Event   `json:"events,omitempty"`
	Snapshot *Snapshot `json:"snapshot,omitempty"`
}

// Config adalah konfigurasi lokal Kawal di %LOCALAPPDATA%\Kawal\config.json.
type Config struct {
	Listen        string   `json:"listen"`
	Server        string   `json:"server,omitempty"`
	FIMPaths      []string `json:"fim_paths"`
	RetentionDays int      `json:"retention_days"`
	ProcessPollMS int      `json:"process_poll_ms"`
	NetworkPollMS int      `json:"network_poll_ms"`
	AutoOpen      bool     `json:"auto_open"`
}

func DefaultConfig() Config {
	return Config{
		Listen:        "127.0.0.1:8787",
		FIMPaths:      []string{},
		RetentionDays: 14,
		ProcessPollMS: 400,
		NetworkPollMS: 1500,
		AutoOpen:      true,
	}
}

func normalizeConfig(c *Config) {
	d := DefaultConfig()
	if c.Listen == "" {
		c.Listen = d.Listen
	}
	if c.RetentionDays < 1 {
		c.RetentionDays = d.RetentionDays
	}
	if c.ProcessPollMS < 150 {
		c.ProcessPollMS = d.ProcessPollMS
	}
	if c.NetworkPollMS < 500 {
		c.NetworkPollMS = d.NetworkPollMS
	}
	if c.FIMPaths == nil {
		c.FIMPaths = []string{}
	}
}

// LoadConfig membaca config.json dari dataDir; membuat berkas default bila belum ada.
func LoadConfig(dataDir string) (Config, error) {
	cfg := DefaultConfig()
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return cfg, err
	}
	p := filepath.Join(dataDir, "config.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			normalizeConfig(&cfg)
			b, _ := json.MarshalIndent(cfg, "", "  ")
			return cfg, os.WriteFile(p, b, 0o644)
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DefaultConfig(), err
	}
	normalizeConfig(&cfg)
	return cfg, nil
}
