package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "kawal-test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addTestAlert(t *testing.T, s *Store, ts time.Time, host string, pid int, proc string, sim bool) *model.Alert {
	t.Helper()
	ev := &model.Event{
		Time:      ts,
		Type:      "process_start",
		Source:    "process",
		Host:      host,
		PID:       pid,
		Summary:   proc + " dijalankan",
		Simulated: sim,
		Data:      map[string]any{"process": map[string]any{"name": proc, "pid": pid}},
	}
	if _, err := s.InsertEvent(ev); err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}
	a := &model.Alert{
		Time:      ts,
		RuleID:    "uji-korelasi",
		Title:     "Alert uji",
		Severity:  "high",
		Mitre:     "T1059.001",
		Tactic:    "Execution",
		EventID:   ev.ID,
		Summary:   ev.Summary,
		EventType: ev.Type,
		Host:      host,
		PID:       pid,
		Process:   proc,
		Simulated: sim,
	}
	if _, err := s.InsertAlert(a); err != nil {
		t.Fatalf("InsertAlert: %v", err)
	}
	return a
}

func TestCorrelationRules(t *testing.T) {
	s := newTestStore(t)
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.Local)

	// 1) Alert pertama menjadi insiden sendiri.
	a1 := addTestAlert(t, s, t0, "host-a", 100, "powershell.exe", false)
	if a1.IncidentID != a1.ID {
		t.Fatalf("a1: incident_id=%d, ingin %d", a1.IncidentID, a1.ID)
	}
	// 2) Proses lain dalam 60 detik di host yang sama ikut insiden a1.
	a2 := addTestAlert(t, s, t0.Add(30*time.Second), "host-a", 200, "cmd.exe", false)
	if a2.IncidentID != a1.IncidentID {
		t.Fatalf("a2: incident_id=%d, ingin %d (dalam 60 detik)", a2.IncidentID, a1.IncidentID)
	}
	// 3) Di luar 60 detik, proses & PID berbeda: insiden baru.
	a3 := addTestAlert(t, s, t0.Add(100*time.Second), "host-a", 300, "whoami.exe", false)
	if a3.IncidentID == a1.IncidentID || a3.IncidentID != a3.ID {
		t.Fatalf("a3: incident_id=%d, ingin insiden baru %d", a3.IncidentID, a3.ID)
	}
	// 4) PID sama dengan a3 (meski nama proses berbeda & >60 detik): ikut insiden a3.
	a4 := addTestAlert(t, s, t0.Add(110*time.Second), "host-a", 300, "notepad.exe", false)
	if a4.IncidentID != a3.IncidentID {
		t.Fatalf("a4: incident_id=%d, ingin %d (PID sama)", a4.IncidentID, a3.IncidentID)
	}
	// 5) Nama proses sama dengan a2 meski >60 detik (masih dalam jendela 10 menit).
	a5 := addTestAlert(t, s, t0.Add(200*time.Second), "host-a", 999, "cmd.exe", false)
	if a5.IncidentID != a1.IncidentID {
		t.Fatalf("a5: incident_id=%d, ingin %d (proses sama)", a5.IncidentID, a1.IncidentID)
	}
	// 6) Alert simulasi tidak boleh bergabung dengan insiden nyata, walau PID & waktu sama.
	a6 := addTestAlert(t, s, t0, "host-a", 100, "powershell.exe", true)
	if a6.IncidentID == a1.IncidentID {
		t.Fatalf("a6 (simulasi) bergabung ke insiden nyata %d", a1.IncidentID)
	}
	// 7) Alert simulasi lain dalam 60 detik ikut insiden simulasi a6.
	a7 := addTestAlert(t, s, t0.Add(20*time.Second), "host-a", 777, "powershell.exe", true)
	if a7.IncidentID != a6.IncidentID {
		t.Fatalf("a7: incident_id=%d, ingin %d (sesama simulasi)", a7.IncidentID, a6.IncidentID)
	}
	// 8) Host berbeda tidak pernah digabung.
	a8 := addTestAlert(t, s, t0.Add(20*time.Second), "host-b", 100, "powershell.exe", false)
	if a8.IncidentID == a1.IncidentID || a8.IncidentID != a8.ID {
		t.Fatalf("a8: incident_id=%d, ingin insiden baru %d", a8.IncidentID, a8.ID)
	}
	// 9) Di luar jendela korelasi 10 menit: insiden baru.
	a9 := addTestAlert(t, s, t0.Add(12*time.Minute), "host-a", 100, "powershell.exe", false)
	if a9.IncidentID == a1.IncidentID || a9.IncidentID != a9.ID {
		t.Fatalf("a9: incident_id=%d, ingin insiden baru %d", a9.IncidentID, a9.ID)
	}

	inc1, err := s.GetIncident(a1.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(%d): %v", a1.IncidentID, err)
	}
	if inc1.AlertCount != 3 || len(inc1.Alerts) != 3 || inc1.Simulated {
		t.Fatalf("insiden nyata: alert=%d (%d) simulated=%v, ingin 3/3/false", inc1.AlertCount, len(inc1.Alerts), inc1.Simulated)
	}
	if inc1.Alerts[0].ID != a1.ID || inc1.Alerts[2].ID != a5.ID {
		t.Fatalf("urutan alert insiden salah: %+v", inc1.Alerts)
	}
	if inc1.Start.UnixMilli() != a1.Time.UnixMilli() || inc1.End.UnixMilli() != a5.Time.UnixMilli() {
		t.Fatalf("rentang insiden salah: %v – %v", inc1.Start, inc1.End)
	}

	incSim, err := s.GetIncident(a6.IncidentID)
	if err != nil {
		t.Fatalf("GetIncident(%d): %v", a6.IncidentID, err)
	}
	if incSim.AlertCount != 2 || !incSim.Simulated {
		t.Fatalf("insiden simulasi: alert=%d simulated=%v, ingin 2/true", incSim.AlertCount, incSim.Simulated)
	}

	list, err := s.Incidents(50)
	if err != nil {
		t.Fatalf("Incidents: %v", err)
	}
	if len(list) != 5 {
		t.Fatalf("ingin 5 insiden, dapat %d", len(list))
	}
	for _, inc := range list {
		if len(inc.Alerts) != 0 {
			t.Fatalf("daftar insiden tidak boleh menyertakan detail alert")
		}
		if (inc.ID == a6.IncidentID) != inc.Simulated {
			t.Fatalf("insiden #%d simulated=%v tidak sesuai", inc.ID, inc.Simulated)
		}
	}
}

func TestAlertStatusAndCounts(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	a1 := addTestAlert(t, s, now.Add(-2*time.Minute), "host-a", 10, "cmd.exe", false)
	a2 := addTestAlert(t, s, now.Add(-1*time.Minute), "host-a", 11, "powershell.exe", false)

	got, err := s.UpdateAlertStatus(a1.ID, "ack", "sedang diverifikasi")
	if err != nil {
		t.Fatalf("UpdateAlertStatus: %v", err)
	}
	if got.Status != "ack" || got.Note != "sedang diverifikasi" || got.UpdatedAt.IsZero() {
		t.Fatalf("status/nota tidak tersimpan: %+v", got)
	}

	if _, err := s.UpdateAlertStatus(a2.ID, "bogus", ""); err == nil {
		t.Fatal("status tidak valid seharusnya ditolak")
	}
	if _, err := s.UpdateAlertStatus(99999, "resolved", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alert yang tidak ada: ingin ErrNotFound, dapat %v", err)
	}

	if _, err := s.UpdateAlertStatus(a2.ID, "resolved", "selesai"); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	counts, err := s.Counts()
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts.Status["ack"] != 1 || counts.Status["resolved"] != 1 || counts.Status["open"] != 0 {
		t.Fatalf("counts.status tidak sesuai: %+v", counts.Status)
	}
	// Alert berstatus ack masih dihitung "belum selesai" (severity_open).
	if counts.SeverityOpen["high"] != 1 || counts.SeverityAll["high"] != 2 {
		t.Fatalf("counts.severity tidak sesuai: open=%+v all=%+v", counts.SeverityOpen, counts.SeverityAll)
	}

	got, err = s.UpdateAlertStatus(a1.ID, "resolved", "ditutup setelah verifikasi")
	if err != nil {
		t.Fatalf("resolve a1: %v", err)
	}
	counts, err = s.Counts()
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts.SeverityOpen["high"] != 0 || counts.Status["resolved"] != 2 {
		t.Fatalf("setelah semua selesai: open=%+v status=%+v", counts.SeverityOpen, counts.Status)
	}

	got, err = s.UpdateAlertStatus(a1.ID, "open", "")
	if err != nil {
		t.Fatalf("buka kembali: %v", err)
	}
	if got.Status != "open" || got.Note != "" {
		t.Fatalf("status/nota setelah dibuka kembali: %+v", got)
	}
}

func TestQuerySearchEscapedWindowsPath(t *testing.T) {
	s := newTestStore(t)
	ev := &model.Event{
		Time:    time.Now(),
		Type:    "process_start",
		Source:  "process",
		Host:    "host-a",
		PID:     321,
		Summary: "cmd.exe dijalankan",
		Data: map[string]any{"process": map[string]any{
			"name": "cmd.exe",
			"path": `C:\Windows\System32\cmd.exe`,
		}},
	}
	if _, err := s.InsertEvent(ev); err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}

	for _, q := range []string{`C:\Windows\System32`, `c:\windows\system32\cmd.exe`} {
		events, total, err := s.QueryEvents(EventFilter{Query: q, Limit: 10})
		if err != nil {
			t.Fatalf("QueryEvents(%q): %v", q, err)
		}
		if total != 1 || len(events) != 1 || events[0].ID != ev.ID {
			t.Fatalf("QueryEvents(%q): total=%d len=%d, ingin 1 event #%d", q, total, len(events), ev.ID)
		}
	}
	if _, total, _ := s.QueryEvents(EventFilter{Query: `C:\Tidak\Ada`, Limit: 10}); total != 0 {
		t.Fatalf("pencarian path yang tidak ada seharusnya kosong, dapat %d", total)
	}
}
