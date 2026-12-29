//go:build windows

package agent

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modNtdll             = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInfoProc  = modNtdll.NewProc("NtQueryInformationProcess")
	modIphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTb = modIphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	processQueryLimitedInfo = 0x1000
	processCommandLineInfo  = 60
	afInet                  = 2
	afInet6                 = 23
	tcpTableOwnerPIDAll     = 5
)

type rawProc struct {
	PID  uint32
	PPID uint32
	Name string
}

func listProcesses() ([]rawProc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		if err == windows.ERROR_NO_MORE_FILES {
			return nil, nil
		}
		return nil, err
	}
	out := make([]rawProc, 0, 256)
	for {
		out = append(out, rawProc{PID: pe.ProcessID, PPID: pe.ParentProcessID, Name: windows.UTF16ToString(pe.ExeFile[:])})
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out, nil
}

// processPath mengembalikan path lengkap proses (butuh PROCESS_QUERY_LIMITED_INFORMATION).
func processPath(pid uint32) string {
	h, err := windows.OpenProcess(processQueryLimitedInfo, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// processCmdline membaca command line proses lewat NtQueryInformationProcess(ProcessCommandLineInformation).
// Hanya berhasil untuk proses yang bisa dibuka dengan PROCESS_QUERY_LIMITED_INFORMATION (umumnya sesama pengguna).
func processCmdline(pid uint32) string {
	h, err := windows.OpenProcess(processQueryLimitedInfo, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	var needed uint32
	procNtQueryInfoProc.Call(uintptr(h), processCommandLineInfo, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		needed = 4096
	}
	if needed > 1<<20 {
		needed = 1 << 20
	}
	buf := make([]byte, int(needed)+32)
	var retLen uint32
	status, _, _ := procNtQueryInfoProc.Call(uintptr(h), processCommandLineInfo,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&retLen)))
	runtime.KeepAlive(buf)
	if status != 0 {
		return ""
	}
	// UNICODE_STRING (amd64): Length uint16, MaximumLength uint16, pad 4, Buffer uintptr.
	length := *(*uint16)(unsafe.Pointer(&buf[0]))
	ptr := *(*uintptr)(unsafe.Pointer(&buf[8]))
	if ptr == 0 || length == 0 {
		return ""
	}
	base := uintptr(unsafe.Pointer(&buf[0]))
	if ptr < base || ptr+uintptr(length) > base+uintptr(len(buf)) {
		return ""
	}
	off := int(ptr - base)
	if off < 0 || off+int(length) > len(buf) {
		return ""
	}
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off])), int(length/2))
	return windows.UTF16ToString(u16)
}

// ---------- TCP table ----------

type tcpRow struct {
	Proto      string
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	State      string
	PID        uint32
}

const errInsufficientBuffer = 122

func tcpTableRaw(family, class uint32) ([]byte, error) {
	var size uint32
	r1, _, _ := procGetExtendedTcpTb.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
	if r1 != 0 && r1 != errInsufficientBuffer {
		return nil, fmt.Errorf("GetExtendedTcpTable family=%d kode=%d", family, r1)
	}
	if size == 0 {
		return nil, nil
	}
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size+128)
		sz := uint32(len(buf))
		r1, _, _ = procGetExtendedTcpTb.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 0, uintptr(family), uintptr(class), 0)
		if r1 == 0 {
			if int(sz) > len(buf) {
				sz = uint32(len(buf))
			}
			return buf[:sz], nil
		}
		if r1 == errInsufficientBuffer {
			size = sz
			continue
		}
		return nil, fmt.Errorf("GetExtendedTcpTable family=%d kode=%d", family, r1)
	}
	return nil, fmt.Errorf("GetExtendedTcpTable: buffer tidak cukup")
}

func ipv4String(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", v&0xff, (v>>8)&0xff, (v>>16)&0xff, (v>>24)&0xff)
}

// ntohs untuk port DWORD: port tersimpan dalam urutan byte jaringan di 16 bit rendah.
func portFromDWORD(v uint32) int {
	return int((v>>8)&0xff) | int((v&0xff)<<8)
}

func tcpStateName(s uint32) string {
	switch s {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	}
	return fmt.Sprintf("STATE_%d", s)
}

func parseTCP4(b []byte) []tcpRow {
	if len(b) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(b[0:4])
	out := make([]tcpRow, 0, n)
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*24
		if off+24 > len(b) {
			break
		}
		state := binary.LittleEndian.Uint32(b[off : off+4])
		localAddr := binary.LittleEndian.Uint32(b[off+4 : off+8])
		localPort := binary.LittleEndian.Uint32(b[off+8 : off+12])
		remoteAddr := binary.LittleEndian.Uint32(b[off+12 : off+16])
		remotePort := binary.LittleEndian.Uint32(b[off+16 : off+20])
		pid := binary.LittleEndian.Uint32(b[off+20 : off+24])
		out = append(out, tcpRow{
			Proto:      "tcp",
			LocalIP:    ipv4String(localAddr),
			LocalPort:  portFromDWORD(localPort),
			RemoteIP:   ipv4String(remoteAddr),
			RemotePort: portFromDWORD(remotePort),
			State:      tcpStateName(state),
			PID:        pid,
		})
	}
	return out
}

func parseTCP6(b []byte) []tcpRow {
	if len(b) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(b[0:4])
	out := make([]tcpRow, 0, n)
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*56
		if off+56 > len(b) {
			break
		}
		localIP := net.IP(append([]byte(nil), b[off:off+16]...)).String()
		localPort := binary.LittleEndian.Uint32(b[off+20 : off+24])
		remoteIP := net.IP(append([]byte(nil), b[off+24:off+40]...)).String()
		remotePort := binary.LittleEndian.Uint32(b[off+44 : off+48])
		state := binary.LittleEndian.Uint32(b[off+48 : off+52])
		pid := binary.LittleEndian.Uint32(b[off+52 : off+56])
		out = append(out, tcpRow{
			Proto:      "tcp6",
			LocalIP:    localIP,
			LocalPort:  portFromDWORD(localPort),
			RemoteIP:   remoteIP,
			RemotePort: portFromDWORD(remotePort),
			State:      tcpStateName(state),
			PID:        pid,
		})
	}
	return out
}

func listTCP() ([]tcpRow, error) {
	var out []tcpRow
	b4, err := tcpTableRaw(afInet, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	out = append(out, parseTCP4(b4)...)
	if b6, err6 := tcpTableRaw(afInet6, tcpTableOwnerPIDAll); err6 == nil {
		out = append(out, parseTCP6(b6)...)
	}
	return out, nil
}

// ---------- Autorun ----------

type autorunItem struct {
	Autorun model.Autorun
	File    bool
}

func userStartupDir() string {
	cfg, err := os.UserConfigDir()
	if err != nil || cfg == "" {
		return ""
	}
	return filepath.Join(cfg, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
}

func commonStartupDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		return ""
	}
	return filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
}

// flagAutorun memberi tanda heuristik pada entri autorun yang mencurigakan.
func flagAutorun(command string, isFile bool, fileName string) (bool, string) {
	lc := strings.ToLower(command)
	var reasons []string
	add := func(cond bool, reason string) {
		if !cond {
			return
		}
		for _, r := range reasons {
			if r == reason {
				return
			}
		}
		reasons = append(reasons, reason)
	}
	add(strings.Contains(lc, "powershell") || strings.Contains(lc, "pwsh"), "Menjalankan PowerShell")
	add(strings.Contains(lc, "wscript") || strings.Contains(lc, "cscript"), "Menjalankan Windows Script Host")
	add(strings.Contains(lc, "mshta"), "Menjalankan MSHTA")
	add(strings.Contains(lc, "cmd.exe /c") || strings.Contains(lc, "cmd /c"), "Menjalankan perintah cmd")
	add(strings.Contains(lc, "rundll32") || strings.Contains(lc, "regsvr32"), "Memakai LOLBin")
	add(strings.Contains(lc, "http://") || strings.Contains(lc, "https://"), "Menunjuk URL eksternal")
	add(strings.Contains(lc, "\\temp\\") || strings.Contains(lc, "%temp%"), "Berada di folder Temp")
	add(strings.Contains(lc, "\\users\\public\\"), "Berada di folder Public")
	if isFile {
		ext := strings.ToLower(filepath.Ext(fileName))
		switch ext {
		case ".vbs", ".js", ".hta", ".ps1", ".bat", ".cmd", ".exe":
			add(true, "Skrip/executable di folder Startup ("+ext+")")
		}
	} else {
		for _, e := range []string{".vbs", ".hta", ".ps1", ".bat", ".cmd"} {
			if strings.Contains(lc, e) {
				add(true, "Menunjuk berkas skrip "+e)
			}
		}
	}
	if len(reasons) == 0 {
		return false, ""
	}
	if len(reasons) > 3 {
		reasons = reasons[:3]
	}
	return true, strings.Join(reasons, "; ")
}

func collectAutoruns() ([]autorunItem, error) {
	var out []autorunItem
	type regTarget struct {
		label  string
		root   registry.Key
		subkey string
	}
	targets := []regTarget{
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`},
		{`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`, registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Run`},
		{`HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`, registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{`HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
	}
	now := time.Now()
	for _, t := range targets {
		k, err := registry.OpenKey(t.root, t.subkey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(-1)
		if err == nil {
			for _, name := range names {
				val, _, err := k.GetStringValue(name)
				if err != nil {
					continue
				}
				val = strings.TrimSpace(val)
				if val == "" {
					continue
				}
				flagged, reason := flagAutorun(val, false, "")
				out = append(out, autorunItem{Autorun: model.Autorun{
					ID:        "reg|" + t.label + "|" + name,
					Location:  t.label,
					Name:      name,
					Command:   val,
					Flagged:   flagged,
					Reason:    reason,
					UpdatedAt: now,
				}})
			}
		}
		k.Close()
	}

	for _, sd := range []struct{ label, dir string }{
		{"Startup (Pengguna)", userStartupDir()},
		{"Startup (Umum)", commonStartupDir()},
	} {
		if sd.dir == "" {
			continue
		}
		entries, err := os.ReadDir(sd.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.EqualFold(name, "desktop.ini") {
				continue
			}
			full := filepath.Join(sd.dir, name)
			flagged, reason := flagAutorun(full, true, name)
			out = append(out, autorunItem{
				Autorun: model.Autorun{
					ID:        "startup|" + strings.ToLower(full),
					Location:  sd.label,
					Name:      name,
					Command:   full,
					Flagged:   flagged,
					Reason:    reason,
					UpdatedAt: now,
				},
				File: true,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Autorun.Location != out[j].Autorun.Location {
			return out[i].Autorun.Location < out[j].Autorun.Location
		}
		return strings.ToLower(out[i].Autorun.Name) < strings.ToLower(out[j].Autorun.Name)
	})
	return out, nil
}
