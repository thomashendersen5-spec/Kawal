//go:build windows

// Package autostart mengelola pendaftaran Kawal agar mulai otomatis saat
// pengguna login ke Windows. Pendaftaran memakai kunci registry HKCU Run
// (tanpa hak administrator).
package autostart

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	// ValueName adalah nama nilai registry yang dibuat Kawal.
	ValueName = "Kawal"
	// Location adalah lokasi registry yang ditampilkan ke pengguna.
	Location = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

	defaultRunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
)

// runKeyPath dapat diganti oleh unit test agar tidak menyentuh kunci Run asli.
var runKeyPath = defaultRunKeyPath

// runLocationPrefix adalah awalan lokasi (huruf kecil) milik HKCU Run.
const runLocationPrefix = `hkcu\software\microsoft\windows\currentversion\run`

// Command membentuk baris perintah registry Run untuk exe. Argumen --no-open
// dipakai agar peramban tidak terbuka otomatis saat login; dasbor tetap dapat
// dibuka manual di http://127.0.0.1:8787.
func Command(exe string) string {
	return `"` + strings.TrimSpace(exe) + `" --no-open`
}

// Executable mengembalikan path absolut kawal.exe yang sedang berjalan.
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// Status menggambarkan keadaan pendaftaran autostart untuk pengguna saat ini.
type Status struct {
	Enabled bool
	Command string
	Matches bool // true bila entri menunjuk exe yang diberikan
}

// Check membaca nilai Run milik Kawal untuk pengguna saat ini.
func Check(exe string) (Status, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Status{}, nil
		}
		return Status{}, err
	}
	defer k.Close()
	val, _, err := k.GetStringValue(ValueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return Status{}, nil
		}
		return Status{}, err
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return Status{}, nil
	}
	return Status{Enabled: true, Command: val, Matches: Matches(exe, val)}, nil
}

// Enable menulis nilai Run untuk exe dan mengembalikan perintah yang disimpan.
func Enable(exe string) (string, error) {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return "", errors.New("path kawal.exe kosong")
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	cmd := Command(exe)
	if err := k.SetStringValue(ValueName, cmd); err != nil {
		return "", err
	}
	return cmd, nil
}

// Disable menghapus nilai Run milik Kawal. Tidak mengembalikan error bila
// nilainya memang belum ada.
func Disable() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(ValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// ParseExecutable mengambil path program dari baris perintah Windows.
// Mendukung path berkutip (termasuk yang mengandung spasi) dan tanpa kutip.
func ParseExecutable(command string) string {
	s := strings.TrimSpace(command)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		if i := strings.IndexByte(s[1:], '"'); i >= 0 {
			return s[1 : 1+i]
		}
		return strings.Trim(s, `"`)
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

func samePath(a, b string) bool {
	ca := strings.ToLower(filepath.Clean(strings.TrimSpace(a)))
	cb := strings.ToLower(filepath.Clean(strings.TrimSpace(b)))
	return ca != "" && ca == cb
}

// Matches melaporkan apakah baris perintah Run menjalankan exe yang sama.
func Matches(exe, command string) bool {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return false
	}
	p := strings.TrimSpace(ParseExecutable(command))
	p = strings.TrimPrefix(p, `\??\`)
	if p == "" {
		return false
	}
	return samePath(exe, p)
}

// IsOwnAutorun melaporkan apakah sebuah entri autorun adalah pendaftaran
// autostart milik Kawal ini (nilai Run bernama "Kawal" yang menjalankan exe
// yang sama). Entri seperti ini tidak boleh memicu alert baru.
func IsOwnAutorun(exe, location, name, command string) bool {
	if strings.TrimSpace(exe) == "" || !strings.EqualFold(strings.TrimSpace(name), ValueName) {
		return false
	}
	loc := strings.ToLower(strings.TrimSpace(location))
	if !strings.HasPrefix(loc, runLocationPrefix) {
		return false
	}
	return Matches(exe, command)
}
