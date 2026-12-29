//go:build windows

// Package agent berisi kolektor telemetri Windows untuk Kawal:
// proses, koneksi jaringan, entri autorun, dan integritas berkas.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
)

type Agent struct {
	ServerURL string
	Cfg       model.Config
	Host      string
	Version   string
	Logf      func(format string, args ...any)

	events chan model.Event
	client *http.Client

	mu             sync.Mutex
	procs          map[int]model.ProcessInfo
	procCache      map[int]string
	simPIDs        map[int]bool
	conns          []model.ConnInfo
	autoruns       []model.Autorun
	collectors     map[string]model.CollectorInfo
	collectorOrder []string

	logMu       sync.Mutex
	lastSendErr time.Time
	lastSnapErr time.Time
	procErr     time.Time
	netErr      time.Time
	dropErr     time.Time
}

func New(serverURL string, cfg model.Config, version string, logf func(format string, args ...any)) *Agent {
	if logf == nil {
		logf = log.Printf
	}
	host, _ := os.Hostname()
	a := &Agent{
		ServerURL:      strings.TrimRight(serverURL, "/"),
		Cfg:            cfg,
		Host:           host,
		Version:        version,
		Logf:           logf,
		events:         make(chan model.Event, 4096),
		client:         &http.Client{Timeout: 6 * time.Second},
		procs:          map[int]model.ProcessInfo{},
		procCache:      map[int]string{},
		simPIDs:        map[int]bool{},
		collectors:     map[string]model.CollectorInfo{},
		collectorOrder: []string{"Proses", "Jaringan", "Autorun", "Integritas File"},
	}
	for _, n := range a.collectorOrder {
		a.collectors[n] = model.CollectorInfo{Name: n, Status: "memulai"}
	}
	return a
}

func (a *Agent) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	start := func(fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn(ctx)
		}()
	}
	start(a.processLoop)
	start(a.netLoop)
	start(a.autorunLoop)
	start(a.fimLoop)
	start(a.senderLoop)
	start(a.snapshotLoop)

	<-ctx.Done()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

func (a *Agent) logThrottled(key *time.Time, format string, args ...any) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if time.Since(*key) < 10*time.Second {
		return
	}
	*key = time.Now()
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

func (a *Agent) setCollector(name, status, detail string) {
	a.mu.Lock()
	c := a.collectors[name]
	c.Name = name
	c.Status = status
	c.Detail = detail
	a.collectors[name] = c
	a.mu.Unlock()
}

// hasSimMarker mengenali nama/command line artefak simulasi Kawal
// (mis. KawalSim-ab12cd, kawal-sim-ab12cd.exe).
func hasSimMarker(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "kawalsim-") || strings.Contains(l, "kawal-sim-")
}

// isSimPID melaporkan apakah PID termasuk pohon proses simulasi yang sedang berjalan.
func (a *Agent) isSimPID(pid int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.simPIDs[pid]
}

func (a *Agent) emit(ev model.Event, collector string) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if !ev.Simulated && hasSimMarker(ev.Summary) {
		ev.Simulated = true
	}
	ev.Host = a.Host
	if ev.Data == nil {
		ev.Data = map[string]any{}
	}
	a.mu.Lock()
	if c, ok := a.collectors[collector]; ok {
		c.Events++
		a.collectors[collector] = c
	}
	a.mu.Unlock()
	select {
	case a.events <- ev:
	default:
		a.logThrottled(&a.dropErr, "antrean event penuh; event %s dibuang", ev.Type)
	}
}

func (a *Agent) post(path string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, a.ServerURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func (a *Agent) senderLoop(ctx context.Context) {
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	var batch []model.Event
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := a.post("/api/ingest", model.IngestRequest{Events: batch}); err != nil {
			a.logThrottled(&a.lastSendErr, "gagal mengirim event ke server: %v", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case ev := <-a.events:
			batch = append(batch, ev)
			if len(batch) >= 150 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (a *Agent) snapshotLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	send := func() {
		snap := a.buildSnapshot()
		if err := a.post("/api/ingest", model.IngestRequest{Snapshot: &snap}); err != nil {
			a.logThrottled(&a.lastSnapErr, "gagal mengirim snapshot ke server: %v", err)
		}
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func (a *Agent) buildSnapshot() model.Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	snap := model.Snapshot{
		Time:        time.Now(),
		Host:        a.Host,
		Processes:   make([]model.ProcessInfo, 0, len(a.procs)),
		Connections: append([]model.ConnInfo{}, a.conns...),
		Autoruns:    append([]model.Autorun{}, a.autoruns...),
		Collectors:  make([]model.CollectorInfo, 0, len(a.collectorOrder)),
	}
	for _, p := range a.procs {
		snap.Processes = append(snap.Processes, p)
	}
	sort.Slice(snap.Processes, func(i, j int) bool {
		a1, b1 := strings.ToLower(snap.Processes[i].Name), strings.ToLower(snap.Processes[j].Name)
		if a1 != b1 {
			return a1 < b1
		}
		return snap.Processes[i].PID < snap.Processes[j].PID
	})
	for _, n := range a.collectorOrder {
		snap.Collectors = append(snap.Collectors, a.collectors[n])
	}
	return snap
}
