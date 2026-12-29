package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/model"
)

func processEvent(name, cmdline string) *model.Event {
	return &model.Event{
		Time:    time.Now(),
		Type:    "process_start",
		Source:  "process",
		Host:    "host-uji",
		PID:     4242,
		Summary: name + " dijalankan",
		Data: map[string]any{"process": map[string]any{
			"name":    name,
			"cmdline": cmdline,
			"pid":     4242,
			"parent":  map[string]any{"name": "cmd.exe", "pid": 100},
		}},
	}
}

func matchedIDs(matches []Match) []string {
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.Meta.ID)
	}
	return out
}

func hasRule(matches []Match, id string) bool {
	for _, m := range matches {
		if m.Meta.ID == id {
			return true
		}
	}
	return false
}

func TestBuiltinRulesLoad(t *testing.T) {
	e := New()
	n, err := e.Reload("")
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if n != 15 || e.Count() != 15 {
		t.Fatalf("ingin 15 aturan bawaan, dapat %d (Count=%d)", n, e.Count())
	}
	for _, r := range e.List() {
		if !r.Builtin {
			t.Fatalf("aturan %s seharusnya bertanda bawaan", r.ID)
		}
		if r.ID == "" || r.Title == "" || r.Condition == "" || r.Severity == "" {
			t.Fatalf("metadata aturan tidak lengkap: %+v", r)
		}
	}
}

func TestEncodedPowerShellMatches(t *testing.T) {
	e := New()
	if _, err := e.Reload(""); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	hit := e.Match(processEvent("powershell.exe", `powershell.exe -NoProfile -WINDOWSTYLE HIDDEN -EncodedCommand SQBFAFgA`))
	if !hasRule(hit, "kawal-ps-encoded") {
		t.Fatalf("aturan kawal-ps-encoded harus cocok, dapat %v", matchedIDs(hit))
	}

	clean := e.Match(processEvent("powershell.exe", `powershell.exe -NoProfile -Command Get-Date`))
	if len(clean) != 0 {
		t.Fatalf("perintah PowerShell biasa tidak boleh memicu aturan, dapat %v", matchedIDs(clean))
	}

	// logsource.event_type harus membatasi aturan pada jenis event yang tepat.
	ev := processEvent("powershell.exe", `powershell.exe -enc SQBFAFgA`)
	ev.Type = "net_connect"
	if got := e.Match(ev); len(got) != 0 {
		t.Fatalf("event net_connect tidak boleh cocok dengan aturan process_start, dapat %v", matchedIDs(got))
	}
}

func TestCustomRuleOverrideAndOperators(t *testing.T) {
	dir := t.TempDir()
	rule := `
id: kawal-ps-encoded
title: Aturan kustom menimpa aturan bawaan
severity: medium
mitre: T1059.001
tactic: Execution
logsource:
  event_type: process_start
detection:
  selection:
    process.name|contains|all: [powershell, exe]
    process.cmdline|re: 'sekret\d+'
  filter:
    process.cmdline|contains: aman
  condition: selection and not filter
`
	if err := os.WriteFile(filepath.Join(dir, "override.yaml"), []byte(strings.TrimSpace(rule)), 0o644); err != nil {
		t.Fatal(err)
	}
	// Berkas non-YAML harus diabaikan.
	if err := os.WriteFile(filepath.Join(dir, "catatan.txt"), []byte("bukan aturan"), 0o644); err != nil {
		t.Fatal(err)
	}

	e := New()
	n, err := e.Reload(dir)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if n != 15 {
		t.Fatalf("override tidak boleh menambah jumlah aturan, dapat %d", n)
	}

	var overridden *model.Rule
	for _, r := range e.List() {
		if r.ID == "kawal-ps-encoded" {
			rr := r
			overridden = &rr
		}
	}
	if overridden == nil {
		t.Fatal("aturan kawal-ps-encoded hilang setelah override")
	}
	if overridden.Builtin || overridden.Severity != "medium" || overridden.Title != "Aturan kustom menimpa aturan bawaan" {
		t.Fatalf("override tidak diterapkan: %+v", *overridden)
	}

	if !hasRule(e.Match(processEvent("PowerShell.exe", "jalankan sekret42 sekarang")), "kawal-ps-encoded") {
		t.Fatal("aturan override harus cocok dengan perintah sekret42")
	}
	if hasRule(e.Match(processEvent("powershell.exe", "jalankan sekret42 dalam mode aman")), "kawal-ps-encoded") {
		t.Fatal("filter 'aman' harus menggugurkan kecocokan")
	}
	// Aturan bawaan yang tertimpa tidak lagi memicu perintah -EncodedCommand.
	if hasRule(e.Match(processEvent("powershell.exe", "-EncodedCommand SQBFAFgA")), "kawal-ps-encoded") {
		t.Fatal("aturan bawaan seharusnya sudah tertimpa aturan kustom")
	}

	// Kembali ke folder kosong: aturan bawaan pulih.
	if _, err := e.Reload(t.TempDir()); err != nil {
		t.Fatalf("Reload ulang: %v", err)
	}
	if !hasRule(e.Match(processEvent("powershell.exe", "-EncodedCommand SQBFAFgA")), "kawal-ps-encoded") {
		t.Fatal("aturan bawaan harus kembali aktif setelah folder kustom kosong")
	}
}

func TestReloadRejectsInvalidRules(t *testing.T) {
	cases := map[string]string{
		"tanpa title": `
id: tanpa-title
severity: high
detection:
  selection:
    process.name: a.exe
  condition: selection`,
		"severity tidak dikenal": `
id: uji
title: Uji
severity: extreme
detection:
  selection:
    process.name: a.exe
  condition: selection`,
		"modifier tidak didukung": `
id: uji
title: Uji
detection:
  selection:
    process.name|xor: a.exe
  condition: selection`,
		"seleksi tidak didefinisikan": `
id: uji
title: Uji
detection:
  selection:
    process.name: a.exe
  condition: selection or lainnya`,
		"sintaks kondisi rusak": `
id: uji
title: Uji
detection:
  selection:
    process.name: a.exe
  condition: selection and (not`,
		"regex tidak valid": `
id: uji
title: Uji
detection:
  selection:
    process.cmdline|re: '[tidak-tertutup'
  condition: selection`,
		"tanpa detection": `
id: uji
title: Uji
severity: low`,
	}
	for name, yaml := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "rusak.yaml"), []byte(strings.TrimSpace(yaml)), 0o644); err != nil {
				t.Fatal(err)
			}
			e := New()
			if _, err := e.Reload(dir); err == nil {
				t.Fatalf("aturan tidak valid seharusnya ditolak: %s", name)
			}
		})
	}
}

func TestConditionBooleanLogic(t *testing.T) {
	dir := t.TempDir()
	rule := `
id: uji-logika
title: Uji logika boolean
severity: low
detection:
  a:
    process.name|startswith: power
  b:
    process.cmdline|endswith: -x
  c:
    process.parent.name: cmd.exe
  condition: (a and b) or (c and not b)
`
	if err := os.WriteFile(filepath.Join(dir, "logika.yaml"), []byte(strings.TrimSpace(rule)), 0o644); err != nil {
		t.Fatal(err)
	}
	e := New()
	if _, err := e.Reload(dir); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	// processEvent selalu memakai induk cmd.exe, jadi kedua cabang kondisi berlaku.
	for _, tc := range []struct {
		name, cmd string
		want      bool
	}{
		{"a dan b terpenuhi", " -x", true},
		{"c terpenuhi, b tidak", " -y", true},
	} {
		ev := processEvent("PowerShell.exe", "powershell.exe"+tc.cmd)
		got := hasRule(e.Match(ev), "uji-logika")
		if got != tc.want {
			t.Fatalf("%s: ingin %v, dapat %v", tc.name, tc.want, got)
		}
	}
	// Tanpa induk cmd.exe: hanya (a and b) yang bisa terpenuhi.
	ev := processEvent("powershell.exe", "powershell.exe -x")
	ev.Data["process"].(map[string]any)["parent"] = map[string]any{"name": "explorer.exe", "pid": 1}
	if !hasRule(e.Match(ev), "uji-logika") {
		t.Fatal("a and b seharusnya tetap cocok tanpa induk cmd.exe")
	}
	evY := processEvent("powershell.exe", "powershell.exe -y")
	evY.Data["process"].(map[string]any)["parent"] = map[string]any{"name": "explorer.exe", "pid": 1}
	if hasRule(e.Match(evY), "uji-logika") {
		t.Fatal("tanpa induk cmd.exe dan tanpa akhiran -x, aturan tidak boleh cocok")
	}
}

func TestFlattenNestedData(t *testing.T) {
	ev := processEvent("cmd.exe", "whoami")
	flat := Flatten(ev)
	for k, want := range map[string]string{
		"process.name":        "cmd.exe",
		"process.cmdline":     "whoami",
		"process.parent.name": "cmd.exe",
		"event.type":          "process_start",
		"summary":             "cmd.exe dijalankan",
	} {
		if got := valueString(flat[k]); got != want {
			t.Fatalf("Flatten()[%q] = %q, ingin %q", k, got, want)
		}
	}
}
