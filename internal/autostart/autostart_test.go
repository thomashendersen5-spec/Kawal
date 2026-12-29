//go:build windows

package autostart

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestCommandAndParse(t *testing.T) {
	exe := `C:\Program Files\Kawal\kawal.exe`
	cmd := Command(exe)
	want := `"C:\Program Files\Kawal\kawal.exe" --no-open`
	if cmd != want {
		t.Fatalf("Command = %q, ingin %q", cmd, want)
	}
	if got := ParseExecutable(cmd); got != exe {
		t.Fatalf("ParseExecutable = %q, ingin %q", got, exe)
	}
	cases := map[string]string{
		`"C:\Tools\kawal.exe"`:                `C:\Tools\kawal.exe`,
		`"C:\Tools\kawal.exe" --no-open`:      `C:\Tools\kawal.exe`,
		`C:\Tools\kawal.exe --no-open`:        `C:\Tools\kawal.exe`,
		`  "C:\A B\kawal.exe"   --listen x  `: `C:\A B\kawal.exe`,
		`"C:\TanpaPenutup\kawal.exe`:          `C:\TanpaPenutup\kawal.exe`,
		`""`:                                  ``,
		`   `:                                 ``,
		`C:\Tools\kawal.exe`:                  `C:\Tools\kawal.exe`,
	}
	for in, want := range cases {
		if got := ParseExecutable(in); got != want {
			t.Errorf("ParseExecutable(%q) = %q, ingin %q", in, got, want)
		}
	}
}

func TestMatches(t *testing.T) {
	exe := `C:\Tools\Kawal\kawal.exe`
	yes := []string{
		`"C:\Tools\Kawal\kawal.exe" --no-open`,
		`"c:\tools\kawal\KAWAL.EXE"`,
		`C:\Tools\Kawal\kawal.exe`,
		`\??\C:\Tools\Kawal\kawal.exe --no-open`,
		`"C:\Tools\Kawal\.\kawal.exe" --no-open`,
	}
	for _, cmd := range yes {
		if !Matches(exe, cmd) {
			t.Errorf("Matches(%q) seharusnya true", cmd)
		}
	}
	no := []string{
		``,
		`"C:\Tools\Kawal\kawal-lain.exe"`,
		`"C:\Lain\kawal.exe" --no-open`,
		`"C:\Tools\Kawal\kawal.exe.bak"`,
	}
	for _, cmd := range no {
		if Matches(exe, cmd) {
			t.Errorf("Matches(%q) seharusnya false", cmd)
		}
	}
	if Matches("", `"C:\Tools\Kawal\kawal.exe"`) {
		t.Error("Matches dengan exe kosong seharusnya false")
	}
}

func TestIsOwnAutorun(t *testing.T) {
	exe := `C:\Tools\Kawal\kawal.exe`
	cmd := Command(exe)
	if !IsOwnAutorun(exe, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "Kawal", cmd) {
		t.Fatal("entri autostart Kawal sendiri seharusnya terdeteksi")
	}
	if !IsOwnAutorun(exe, `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`, "kawal", cmd) {
		t.Fatal("lokasi RunOnce dengan exe sama seharusnya terdeteksi")
	}
	no := []struct {
		loc, name, cmd string
	}{
		{`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, "Kawal", cmd},
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "Lain", cmd},
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "Kawal", `"C:\Other\evil.exe" --no-open`},
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "Kawal", ""},
	}
	for _, c := range no {
		if IsOwnAutorun(exe, c.loc, c.name, c.cmd) {
			t.Errorf("IsOwnAutorun(%q, %q, %q) seharusnya false", c.loc, c.name, c.cmd)
		}
	}
}

// TestRegistryRoundTrip memakai subkunci uji sementara agar kunci Run asli
// milik pengguna tidak tersentuh.
func TestRegistryRoundTrip(t *testing.T) {
	orig := runKeyPath
	testPath := fmt.Sprintf(`Software\KawalAutostartTest-%d`, os.Getpid())
	runKeyPath = testPath
	defer func() {
		runKeyPath = orig
		_ = registry.DeleteKey(registry.CURRENT_USER, testPath)
	}()

	exe := `C:\Tools\Kawal\kawal.exe`
	st, err := Check(exe)
	if err != nil {
		t.Fatalf("Check awal: %v", err)
	}
	if st.Enabled {
		t.Fatal("nilai awal seharusnya belum aktif")
	}

	cmd, err := Enable(exe)
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if cmd != Command(exe) {
		t.Fatalf("Enable mengembalikan %q, ingin %q", cmd, Command(exe))
	}
	st, err = Check(exe)
	if err != nil {
		t.Fatalf("Check setelah enable: %v", err)
	}
	if !st.Enabled || !st.Matches || st.Command != cmd {
		t.Fatalf("status setelah enable tidak sesuai: %+v", st)
	}

	// Entri yang menunjuk exe lain tetap aktif, tetapi Matches false.
	st, err = Check(`D:\Lain\kawal.exe`)
	if err != nil {
		t.Fatalf("Check exe lain: %v", err)
	}
	if !st.Enabled || st.Matches {
		t.Fatalf("status untuk exe lain seharusnya Enabled=true Matches=false: %+v", st)
	}

	if err := Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	st, err = Check(exe)
	if err != nil {
		t.Fatalf("Check setelah disable: %v", err)
	}
	if st.Enabled {
		t.Fatalf("nilai seharusnya terhapus: %+v", st)
	}
	// Disable pada nilai yang sudah tidak ada harus tetap sukses.
	if err := Disable(); err != nil {
		t.Fatalf("Disable kedua: %v", err)
	}
}
