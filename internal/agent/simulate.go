//go:build windows

package agent

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf16"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	"golang.org/x/sys/windows"
)

// SimEnv adalah lingkungan untuk menjalankan simulasi serangan jinak.
type SimEnv struct {
	BaseURL string // mis. http://127.0.0.1:8787
	Logf    func(format string, args ...any)
}

// SimulationDef adalah satu skenario simulasi beserta fungsi eksekusinya.
type SimulationDef struct {
	Meta model.Simulation
	Run  func(env SimEnv)
}

func randSuffix() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func simLog(env SimEnv, format string, args ...any) {
	if env.Logf != nil {
		env.Logf(format, args...)
	}
}

func powershellPath() string {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return "powershell.exe"
}

// encodePS meng-encode skrip PowerShell ke Base64 UTF-16LE (format -EncodedCommand).
func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func startHidden(exe string, args ...string) (*exec.Cmd, error) {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func waitHidden(env SimEnv, exe string, args ...string) {
	cmd, err := startHidden(exe, args...)
	if err != nil {
		simLog(env, "simulasi %s gagal dijalankan: %v", filepath.Base(exe), err)
		return
	}
	_ = cmd.Wait()
}

// Simulations mengembalikan daftar skenario simulasi jinak yang aman dijalankan di PC sendiri.
func Simulations() []SimulationDef {
	return []SimulationDef{
		{
			Meta: model.Simulation{
				ID:          "encoded-powershell",
				Title:       "PowerShell terenkode",
				Description: "Menjalankan PowerShell tersembunyi dengan perintah -EncodedCommand (hanya menunggu 1,5 detik lalu selesai). Memicu aturan PowerShell terenkode.",
				Technique:   "T1059.001 · Execution",
			},
			Run: func(env SimEnv) {
				go func() {
					script := "Start-Sleep -Milliseconds 1500; Write-Output 'Kawal lab simulation'"
					_ = startHidden // referensi agar tidak dihapus tooling
					waitHidden(env, powershellPath(), "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encodePS(script))
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "ps-download-cradle",
				Title:       "PowerShell download cradle (lokal)",
				Description: "PowerShell mengunduh berkas teks dari endpoint lambat server Kawal memakai Net.WebClient.DownloadString, tanpa mengeksekusi kontennya. Memicu aturan download cradle (kritis).",
				Technique:   "T1059.001 · Execution",
			},
			Run: func(env SimEnv) {
				go func() {
					script := fmt.Sprintf("$ProgressPreference='SilentlyContinue'; $wc = New-Object Net.WebClient; $u = '%s/lab/slow/kawal-sim.txt'; $s = $wc.DownloadString($u); Write-Output ('Simulasi Kawal: unduh ' + $s.Length + ' karakter; penanda iex tidak dieksekusi')", env.BaseURL)
					waitHidden(env, powershellPath(), "-NoProfile", "-NonInteractive", "-Command", script)
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "schtasks-persistence",
				Title:       "Scheduled Task sementara",
				Description: "Membuat Scheduled Task sekali-jalan (menunjuk notepad.exe) lalu langsung menghapusnya setelah ±1,5 detik. Memicu aturan pembuatan task via command line.",
				Technique:   "T1053.005 · Persistence",
			},
			Run: func(env SimEnv) {
				go func() {
					name := "KawalSim-" + randSuffix()
					script := fmt.Sprintf("schtasks /create /tn %s /tr notepad.exe /sc once /st 23:59 /f >nul 2>&1 & ping -n 2 127.0.0.1 >nul & schtasks /delete /tn %s /f >nul 2>&1", name, name)
					waitHidden(env, "cmd.exe", "/d", "/c", script)
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "registry-run-persistence",
				Title:       "Entri Run sementara",
				Description: "Menambah nilai Run di HKCU (menunjuk notepad.exe) selama ±4 detik lalu menghapusnya. Memicu aturan persistensi registry, autorun baru, dan perubahan autorun.",
				Technique:   "T1547.001 · Persistence",
			},
			Run: func(env SimEnv) {
				go func() {
					name := "KawalSim-" + randSuffix()
					script := fmt.Sprintf("reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v %s /t REG_SZ /d notepad.exe /f >nul 2>&1 & ping -n 5 127.0.0.1 >nul & reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v %s /f >nul 2>&1", name, name)
					waitHidden(env, "cmd.exe", "/d", "/c", script)
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "recon-discovery",
				Title:       "Pengintaian via cmd",
				Description: "Menjalankan whoami dan net user lewat cmd (hanya membaca informasi). Memicu aturan Discovery.",
				Technique:   "T1082 · Discovery",
			},
			Run: func(env SimEnv) {
				go func() {
					script := "whoami >nul 2>&1 & net user >nul 2>&1 & ping -n 2 127.0.0.1 >nul"
					waitHidden(env, "cmd.exe", "/d", "/c", script)
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "temp-binary",
				Title:       "Biner di folder Temp",
				Description: "Menyalin ping.exe ke folder Temp dengan nama lain, menjalankannya ±2 detik, lalu menghapusnya. Memicu aturan eksekusi dari folder Temp.",
				Technique:   "T1204.002 · Execution",
			},
			Run: func(env SimEnv) {
				go func() {
					src := filepath.Join(os.Getenv("SystemRoot"), "System32", "ping.exe")
					dst := filepath.Join(os.TempDir(), "kawal-sim-"+randSuffix()+".exe")
					if err := copyFile(src, dst); err != nil {
						simLog(env, "gagal menyalin biner simulasi: %v", err)
						return
					}
					defer os.Remove(dst)
					waitHidden(env, dst, "-n", "3", "127.0.0.1")
				}()
			},
		},
		{
			Meta: model.Simulation{
				ID:          "startup-drop",
				Title:       "Berkas di folder Startup",
				Description: "Menaruh berkas .cmd jinak di folder Startup selama ±4,5 detik lalu menghapusnya. Memicu aturan berkas Startup, autorun mencurigakan, dan autorun baru.",
				Technique:   "T1547.001 · Persistence",
			},
			Run: func(env SimEnv) {
				go func() {
					dir := userStartupDir()
					if dir == "" {
						simLog(env, "folder Startup tidak ditemukan")
						return
					}
					if err := os.MkdirAll(dir, 0o755); err != nil {
						simLog(env, "gagal menyiapkan folder Startup: %v", err)
						return
					}
					path := filepath.Join(dir, "KawalSim-"+randSuffix()+".cmd")
					content := "@echo off\r\nrem Simulasi Kawal - berkas ini akan dihapus otomatis\r\n"
					if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
						simLog(env, "gagal menulis berkas simulasi: %v", err)
						return
					}
					defer os.Remove(path)
					time.Sleep(4500 * time.Millisecond)
				}()
			},
		},
	}
}

func FindSimulation(id string) (SimulationDef, bool) {
	for _, s := range Simulations() {
		if s.Meta.ID == id {
			return s, true
		}
	}
	return SimulationDef{}, false
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}
