//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/thomashendersen5-spec/kawal/internal/autostart"
)

// runAutostartCLI mengelola pendaftaran Kawal di HKCU Run agar mulai otomatis
// saat pengguna login ke Windows.
func runAutostartCLI(action string) int {
	action = strings.ToLower(strings.TrimSpace(action))
	if action == "" {
		action = "status"
	}
	exe, err := autostart.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gagal menentukan lokasi kawal.exe: %v\n", err)
		return 1
	}
	switch action {
	case "status", "cek":
		st, err := autostart.Check(exe)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gagal membaca registry: %v\n", err)
			return 1
		}
		fmt.Printf("Autostart Kawal (%s\\%s)\n", autostart.Location, autostart.ValueName)
		if !st.Enabled {
			fmt.Println("  Status   : nonaktif")
			fmt.Println("  Aktifkan : kawal autostart enable")
			return 0
		}
		fmt.Println("  Status   : aktif")
		fmt.Printf("  Perintah : %s\n", st.Command)
		if st.Matches {
			fmt.Println("  Program  : kawal.exe ini")
		} else {
			fmt.Println("  Perhatian: entri menunjuk program lain, bukan kawal.exe ini.")
			fmt.Println("             Jalankan `kawal autostart enable` untuk memperbaruinya.")
		}
		return 0
	case "enable", "on", "aktifkan":
		cmd, err := autostart.Enable(exe)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gagal mengaktifkan autostart: %v\n", err)
			return 1
		}
		fmt.Println("Autostart Kawal diaktifkan untuk pengguna saat ini.")
		fmt.Printf("  Registry : %s\\%s\n", autostart.Location, autostart.ValueName)
		fmt.Printf("  Perintah : %s\n", cmd)
		fmt.Println("Kawal akan mulai otomatis setiap Anda login ke Windows (tanpa membuka peramban).")
		fmt.Println("Dasbor tetap di http://127.0.0.1:8787; nonaktifkan dengan `kawal autostart disable`.")
		return 0
	case "disable", "off", "nonaktifkan":
		if err := autostart.Disable(); err != nil {
			fmt.Fprintf(os.Stderr, "gagal menonaktifkan autostart: %v\n", err)
			return 1
		}
		fmt.Println("Autostart Kawal dinonaktifkan (nilai registry `Kawal` dihapus).")
		fmt.Println("Proses Kawal yang sedang berjalan tidak dihentikan.")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Aksi autostart tidak dikenal: %s\nGunakan: kawal autostart [status|enable|disable]\n", action)
		return 2
	}
}
