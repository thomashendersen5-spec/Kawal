package server

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	"github.com/thomashendersen5-spec/kawal/internal/store"
)

func parseReportTemplate() (*template.Template, error) {
	return template.New("report").Parse(reportHTML)
}

type reportSevRow struct {
	Key        string
	Label      string
	Total      int
	Unresolved int
}

type reportAlertRow struct {
	Time     string
	Severity string
	SevLabel string
	Status   string
	Title    string
	RuleID   string
	Mitre    string
	Process  string
	Summary  string
	Incident int64
}

type reportIncident struct {
	ID       int64
	Title    string
	Severity string
	SevLabel string
	Status   string
	StLabel  string
	Range    string
	Duration string
	AlertN   int
	Tactics  string
	Alerts   []reportAlertRow
}

type reportView struct {
	GeneratedAt string
	Host        string
	Version     string
	DataDir     string
	DBPath      string

	EventsTotal int64
	Events24h   int64
	AlertsTotal int64
	Alerts24h   int64
	OpenTotal   int64
	OpenHigh    int64
	RulesCount  int
	CustomRules int

	SevRows       []reportSevRow
	Incidents     []reportIncident
	IncidentCount int
	OpenAlerts    []reportAlertRow
	OtherAlerts   int
	Tactics       []mitreTactic
	TechCount     int
}

func sevLabelID(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "Kritis"
	case "high":
		return "Tinggi"
	case "medium":
		return "Sedang"
	case "low":
		return "Rendah"
	}
	return s
}

func statusLabelID(s string) string {
	switch strings.ToLower(s) {
	case "open":
		return "Terbuka"
	case "ack":
		return "Ditangani"
	case "false_positive":
		return "False positive"
	case "resolved":
		return "Selesai"
	case "closed":
		return "Selesai"
	}
	return s
}

func eventTypeLabelID(s string) string {
	switch strings.ToLower(s) {
	case "process_start":
		return "Proses mulai"
	case "net_connect":
		return "Koneksi keluar"
	case "net_listen":
		return "Port dibuka"
	case "autorun_added":
		return "Autorun ditambah"
	case "autorun_removed":
		return "Autorun dihapus"
	case "file_change":
		return "Perubahan berkas"
	}
	return s
}

func fmtLocal(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("02 Jan 2006 15:04:05")
}

func fmtClock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("15:04:05")
}

func alertRow(a model.Alert) reportAlertRow {
	return reportAlertRow{
		Time:     fmtClock(a.Time),
		Severity: strings.ToLower(a.Severity),
		SevLabel: sevLabelID(a.Severity),
		Status:   strings.ToLower(a.Status),
		Title:    a.Title,
		RuleID:   a.RuleID,
		Mitre:    a.Mitre,
		Process:  a.Process,
		Summary:  a.Summary,
		Incident: a.IncidentID,
	}
}

func (s *Server) buildReportView() reportView {
	now := time.Now()
	stats, _ := s.store.Stats()
	counts, _ := s.store.Counts()
	v := reportView{
		GeneratedAt: fmtLocal(now),
		Host:        s.hostName(),
		Version:     s.opts.Version,
		DataDir:     s.opts.DataDir,
		DBPath:      s.store.Path(),
		EventsTotal: stats.EventsTotal,
		Events24h:   stats.Events24h,
		AlertsTotal: stats.AlertsTotal,
		Alerts24h:   stats.Alerts24h,
		OpenTotal:   stats.OpenTotal,
		OpenHigh:    stats.OpenHigh,
	}

	rules := s.engine.List()
	v.RulesCount = len(rules)
	for _, r := range rules {
		if !r.Builtin {
			v.CustomRules++
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		v.SevRows = append(v.SevRows, reportSevRow{
			Key:        sev,
			Label:      sevLabelID(sev),
			Total:      counts.SeverityAll[sev],
			Unresolved: counts.SeverityOpen[sev],
		})
	}

	// Insiden terbaru beserta langkah-langkahnya.
	if incs, err := s.store.Incidents(10); err == nil {
		for _, inc := range incs {
			detail, err := s.store.GetIncident(inc.ID)
			if err != nil {
				continue
			}
			ri := reportIncident{
				ID:       detail.ID,
				Title:    detail.Title,
				Severity: strings.ToLower(detail.Severity),
				SevLabel: sevLabelID(detail.Severity),
				Status:   detail.Status,
				StLabel:  statusLabelID(detail.Status),
				AlertN:   detail.AlertCount,
				Tactics:  strings.Join(detail.Tactics, ", "),
				Range: fmt.Sprintf("%s – %s · %s",
					detail.Start.Local().Format("02 Jan 15:04:05"),
					detail.End.Local().Format("15:04:05"),
					detail.End.Local().Format("MST")),
			}
			dur := detail.End.Sub(detail.Start)
			if dur < time.Minute {
				ri.Duration = fmt.Sprintf("%d dtk", int(dur.Seconds()))
			} else {
				ri.Duration = fmt.Sprintf("%d mnt %d dtk", int(dur.Minutes()), int(dur.Seconds())%60)
			}
			for _, a := range detail.Alerts {
				ri.Alerts = append(ri.Alerts, alertRow(a))
			}
			v.Incidents = append(v.Incidents, ri)
		}
	}
	v.IncidentCount = len(v.Incidents)

	// Alert yang belum selesai (terbuka + ditangani), diurutkan berdasarkan tingkat.
	var pending []model.Alert
	for _, st := range []string{"open", "ack"} {
		list, _, _ := s.store.QueryAlerts(store.AlertFilter{Status: st, Limit: 200})
		pending = append(pending, list...)
	}
	sort.SliceStable(pending, func(i, j int) bool {
		ri, rj := alertSevRank(pending[i].Severity), alertSevRank(pending[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return pending[i].Time.After(pending[j].Time)
	})
	for i, a := range pending {
		if i >= 30 {
			v.OtherAlerts = len(pending) - 30
			break
		}
		v.OpenAlerts = append(v.OpenAlerts, alertRow(a))
	}

	v.Tactics = s.mitreData()
	for _, t := range v.Tactics {
		for _, tech := range t.Techniques {
			if tech.Mitre != "—" {
				v.TechCount++
			}
		}
	}
	return v
}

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
	}
	return 0
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	v := s.buildReportView()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.reportTmpl.Execute(w, v); err != nil {
		s.logf("gagal merender laporan: %v", err)
	}
}

const reportHTML = `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laporan Keamanan — {{.Host}}</title>
<style>
  :root { --ink:#0f172a; --muted:#5b6b82; --line:#dbe3ec; --soft:#f3f6fa; --teal:#0d9488;
          --critical:#b91c1c; --high:#c2410c; --medium:#a16207; --low:#1d4ed8; }
  * { box-sizing:border-box; }
  body { margin:0; background:#eef2f6; color:var(--ink);
         font-family:"Segoe UI",system-ui,-apple-system,sans-serif; font-size:12px; line-height:1.5; }
  .sheet { max-width:1000px; margin:24px auto; background:#fff; padding:40px 46px 48px;
           box-shadow:0 10px 30px rgba(15,23,42,.10); border-radius:8px; }
  .printbar { max-width:1000px; margin:18px auto -10px; display:flex; justify-content:flex-end; gap:8px; padding:0 4px; }
  .printbar button { border:0; border-radius:8px; padding:10px 16px; font:inherit; font-weight:600; cursor:pointer; }
  .printbar .primary { background:#0f766e; color:#fff; }
  .printbar .ghost { background:#fff; color:#0f172a; border:1px solid var(--line); }
  header { display:flex; justify-content:space-between; align-items:flex-start; gap:20px;
           padding-bottom:18px; border-bottom:2px solid var(--ink); }
  .brand { display:flex; align-items:center; gap:12px; }
  .mark { width:38px; height:38px; border-radius:10px; background:#0f172a; color:#5eead4; display:grid; place-items:center; }
  .brand h1 { margin:0; font-size:19px; letter-spacing:-.02em; }
  .brand p { margin:0; color:var(--muted); font-size:11px; }
  .meta { text-align:right; color:var(--muted); font-size:11px; line-height:1.7; }
  .meta b { color:var(--ink); }
  h2 { font-size:14px; margin:28px 0 10px; letter-spacing:-.01em; display:flex; align-items:center; gap:8px; }
  h2::before { content:""; width:4px; height:14px; border-radius:2px; background:var(--teal); display:inline-block; }
  p { margin:8px 0; }
  .lead { font-size:13px; color:#1e293b; }
  .cards { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-top:12px; }
  .card { border:1px solid var(--line); border-radius:8px; padding:12px 14px; background:linear-gradient(180deg,#fff,#f8fafc); }
  .card .k { color:var(--muted); font-size:10px; text-transform:uppercase; letter-spacing:.08em; font-weight:700; }
  .card .v { font-size:24px; font-weight:700; letter-spacing:-.03em; margin-top:2px; }
  .card .s { color:var(--muted); font-size:10.5px; }
  table { width:100%; border-collapse:collapse; margin-top:6px; }
  th { text-align:left; font-size:10px; text-transform:uppercase; letter-spacing:.07em; color:var(--muted);
       border-bottom:1px solid var(--line); padding:6px 8px; }
  td { padding:7px 8px; border-bottom:1px solid #edf1f6; vertical-align:top; }
  tr { page-break-inside:avoid; }
  .num { text-align:right; font-variant-numeric:tabular-nums; }
  .mono { font-family:Consolas,"Cascadia Mono",monospace; font-size:11px; }
  .muted { color:var(--muted); }
  .pill { display:inline-block; padding:1px 7px; border-radius:99px; font-size:10px; font-weight:700; white-space:nowrap; }
  .sev-critical { background:#fee2e2; color:var(--critical); }
  .sev-high { background:#ffedd5; color:var(--high); }
  .sev-medium { background:#fef3c7; color:var(--medium); }
  .sev-low { background:#dbeafe; color:var(--low); }
  .st-open { background:#fee2e2; color:#b91c1c; }
  .st-ack { background:#fef3c7; color:#92400e; }
  .st-resolved { background:#d1fae5; color:#047857; }
  .st-false_positive { background:#e2e8f0; color:#475569; }
  .st-closed { background:#d1fae5; color:#047857; }
  .incident { border:1px solid var(--line); border-radius:8px; margin-top:10px; overflow:hidden; page-break-inside:avoid; }
  .inc-head { display:flex; justify-content:space-between; gap:12px; padding:10px 12px; background:var(--soft); border-bottom:1px solid var(--line); }
  .inc-head b { font-size:12.5px; }
  .inc-head small { color:var(--muted); display:block; margin-top:2px; }
  .incident table { margin:0; }
  .incident td, .incident th { border-bottom:1px solid #eef2f6; }
  .incident tr:last-child td { border-bottom:0; }
  .tech-line { margin:2px 0; }
  .empty { border:1px dashed var(--line); border-radius:8px; padding:16px; color:var(--muted); text-align:center; margin-top:8px; }
  footer { margin-top:30px; padding-top:12px; border-top:1px solid var(--line); color:var(--muted); font-size:10.5px; display:flex; justify-content:space-between; gap:12px; }
  @media print {
    body { background:#fff; }
    .printbar { display:none; }
    .sheet { margin:0; box-shadow:none; padding:10mm 8mm; max-width:none; border-radius:0; }
    @page { size:A4; margin:10mm; }
  }
  @media (max-width:720px) { .cards { grid-template-columns:repeat(2,1fr); } .sheet { padding:22px; margin:12px; } header { flex-direction:column; } .meta { text-align:left; } }
</style>
</head>
<body>
<div class="printbar">
  <button class="ghost" onclick="window.close()">Tutup</button>
  <button class="primary" onclick="window.print()">Cetak / Simpan sebagai PDF</button>
</div>
<div class="sheet">
  <header>
    <div class="brand">
      <div class="mark">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-2.9 8.2-7 10-4.1-1.8-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>
      </div>
      <div>
        <h1>Laporan Keamanan Kawal</h1>
        <p>Pemantauan endpoint Windows — dibuat lokal, tanpa cloud</p>
      </div>
    </div>
    <div class="meta">
      <div><b>Host:</b> {{.Host}}</div>
      <div><b>Dibuat:</b> {{.GeneratedAt}}</div>
      <div><b>Versi Kawal:</b> {{.Version}}</div>
    </div>
  </header>

  <h2>Ringkasan eksekutif</h2>
  <p class="lead">
    {{if gt .OpenTotal 0}}
      Terdapat <b>{{.OpenTotal}} alert terbuka</b>{{if gt .OpenHigh 0}}, termasuk <b>{{.OpenHigh}} alert prioritas tinggi/kritis</b>{{end}} yang belum ditangani.
    {{else}}
      Tidak ada alert terbuka — seluruh temuan telah ditangani atau ditutup.
    {{end}}
    Sebanyak {{.EventsTotal}} peristiwa telemetri tercatat ({{.Events24h}} dalam 24 jam terakhir) dan
    {{.IncidentCount}} insiden terkorelasi tersimpan di basis data lokal.
  </p>
  <div class="cards">
    <div class="card"><div class="k">Peristiwa</div><div class="v">{{.EventsTotal}}</div><div class="s">{{.Events24h}} dalam 24 jam</div></div>
    <div class="card"><div class="k">Total alert</div><div class="v">{{.AlertsTotal}}</div><div class="s">{{.Alerts24h}} dalam 24 jam</div></div>
    <div class="card"><div class="k">Alert terbuka</div><div class="v">{{.OpenTotal}}</div><div class="s">{{.OpenHigh}} kritis/tinggi</div></div>
    <div class="card"><div class="k">Aturan deteksi</div><div class="v">{{.RulesCount}}</div><div class="s">{{.CustomRules}} aturan kustom · {{.TechCount}} teknik MITRE</div></div>
  </div>

  <h2>Alert berdasarkan tingkat</h2>
  <table>
    <thead><tr><th>Tingkat</th><th class="num">Total</th><th class="num">Belum selesai</th></tr></thead>
    <tbody>
      {{range .SevRows}}
      <tr>
        <td><span class="pill sev-{{.Key}}">{{.Label}}</span></td>
        <td class="num">{{.Total}}</td>
        <td class="num">{{.Unresolved}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>

  <h2>Alert belum selesai (prioritas penanganan)</h2>
  {{if .OpenAlerts}}
  <table>
    <thead><tr><th>Waktu</th><th>Tingkat</th><th>Alert</th><th>Proses</th><th>Status</th></tr></thead>
    <tbody>
      {{range .OpenAlerts}}
      <tr>
        <td class="mono">{{.Time}}</td>
        <td><span class="pill sev-{{.Severity}}">{{.SevLabel}}</span></td>
        <td><b>{{.Title}}</b><br><span class="muted mono">{{.RuleID}}{{if .Mitre}} · {{.Mitre}}{{end}}</span></td>
        <td class="mono">{{if .Process}}{{.Process}}{{else}}—{{end}}</td>
        <td><span class="pill st-{{.Status}}">{{if eq .Status "open"}}Terbuka{{else}}Ditangani{{end}}</span></td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{if gt .OtherAlerts 0}}<p class="muted">… dan {{.OtherAlerts}} alert belum selesai lainnya (lihat dasbor).</p>{{end}}
  {{else}}
  <div class="empty">Tidak ada alert yang menunggu penanganan.</div>
  {{end}}

  <h2>Insiden terkorelasi</h2>
  {{if .Incidents}}
    {{range .Incidents}}
    <div class="incident">
      <div class="inc-head">
        <div>
          <b>#{{.ID}} · {{.Title}}</b>
          <small>{{.Range}} · durasi {{.Duration}} · {{.AlertN}} alert{{if .Tactics}} · {{.Tactics}}{{end}}</small>
        </div>
        <div>
          <span class="pill sev-{{.Severity}}">{{.SevLabel}}</span>
          <span class="pill st-{{.StLabel}}">{{.StLabel}}</span>
        </div>
      </div>
      <table>
        <thead><tr><th style="width:70px">Waktu</th><th style="width:74px">Tingkat</th><th>Alert</th><th>Proses</th><th>Ringkasan peristiwa</th></tr></thead>
        <tbody>
          {{range .Alerts}}
          <tr>
            <td class="mono">{{.Time}}</td>
            <td><span class="pill sev-{{.Severity}}">{{.SevLabel}}</span></td>
            <td><b>{{.Title}}</b><br><span class="muted mono">{{.RuleID}}{{if .Mitre}} · {{.Mitre}}{{end}}</span></td>
            <td class="mono">{{if .Process}}{{.Process}}{{else}}—{{end}}</td>
            <td class="muted">{{.Summary}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{end}}
  {{else}}
  <div class="empty">Belum ada insiden. Jalankan mode simulasi untuk menguji rantai deteksi.</div>
  {{end}}

  <h2>Cakupan MITRE ATT&CK</h2>
  <table>
    <thead><tr><th>Taktik</th><th>Teknik & jumlah aturan/alert</th><th class="num">Aturan</th><th class="num">Alert</th></tr></thead>
    <tbody>
      {{range .Tactics}}
      <tr>
        <td><b>{{.Tactic}}</b></td>
        <td>
          {{range .Techniques}}<span class="tech-line mono">{{.Mitre}}</span> <span class="muted">({{.Rules}} aturan{{if gt .Alerts 0}}, {{.Alerts}} alert{{end}})</span>{{if ne .Mitre "—"}} · {{end}}{{end}}
        </td>
        <td class="num">{{.Rules}}</td>
        <td class="num">{{.Alerts}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>

  <h2>Metodologi & privasi</h2>
  <p class="muted">
    Data dikumpulkan oleh agen lokal Kawal melalui API Windows (Toolhelp32, NtQueryInformationProcess, GetExtendedTcpTable, Registry,
    dan pemantauan folder). Deteksi dijalankan oleh mesin aturan YAML bergaya Sigma; alert dikorelasikan menjadi insiden berdasarkan
    kesamaan proses/PID atau kedekatan waktu (≤ 60 detik, jendela 10 menit). Seluruh data disimpan di komputer ini pada
    <span class="mono">{{.DBPath}}</span> dan tidak dikirim ke pihak ketiga. Laporan ini dapat diekspor ke PDF melalui dialog cetak peramban.
  </p>

  <footer>
    <span>Kawal v{{.Version}} · Security Monitor untuk Windows</span>
    <span>Dibuat otomatis pada {{.GeneratedAt}}</span>
  </footer>
</div>
</body>
</html>
`
