//go:build windows

package agent

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/autostart"
	"github.com/thomashendersen5-spec/kawal/internal/model"
)

// ---------- Kolektor proses ----------

func (a *Agent) processLoop(ctx context.Context) {
	a.scanProcesses(true)
	t := time.NewTicker(time.Duration(a.Cfg.ProcessPollMS) * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.scanProcesses(false)
		}
	}
}

// isDescendantOfSelf menelusuri rantai PPID untuk mengetahui apakah proses
// berada di bawah pohon proses agen Kawal (yaitu proses yang diluncurkan simulasi).
func isDescendantOfSelf(ppid, ownPID int, rawMap map[int]rawProc, oldCopy map[int]model.ProcessInfo) bool {
	cur := ppid
	for i := 0; i < 16 && cur > 0; i++ {
		if cur == ownPID {
			return true
		}
		if rp, ok := rawMap[cur]; ok {
			next := int(rp.PPID)
			if next == cur {
				return false
			}
			cur = next
			continue
		}
		if op, ok := oldCopy[cur]; ok {
			next := op.PPID
			if next == cur {
				return false
			}
			cur = next
			continue
		}
		return false
	}
	return false
}

func (a *Agent) scanProcesses(initial bool) {
	raw, err := listProcesses()
	if err != nil {
		a.setCollector("Proses", "error", err.Error())
		a.logThrottled(&a.procErr, "enumerasi proses gagal: %v", err)
		return
	}
	rawMap := make(map[int]rawProc, len(raw))
	for _, p := range raw {
		rawMap[int(p.PID)] = p
	}

	a.mu.Lock()
	old := a.procs
	oldCopy := make(map[int]model.ProcessInfo, len(old))
	for pid, p := range old {
		oldCopy[pid] = p
	}
	cacheCopy := make(map[int]string, len(a.procCache))
	for pid, n := range a.procCache {
		cacheCopy[pid] = n
	}
	prevSim := make(map[int]bool, len(a.simPIDs))
	for pid, v := range a.simPIDs {
		prevSim[pid] = v
	}
	a.mu.Unlock()

	ownPID := os.Getpid()
	newProcs := make(map[int]model.ProcessInfo, len(rawMap))
	simNow := make(map[int]bool)
	var events []model.Event
	for pid, rp := range rawMap {
		pi, existed := oldCopy[pid]
		if !existed {
			name := rp.Name
			path := processPath(uint32(pid))
			if name == "" && path != "" {
				name = filepath.Base(path)
			}
			ppid := int(rp.PPID)
			parent := ""
			if p, ok := rawMap[ppid]; ok && p.Name != "" {
				parent = p.Name
			} else if p, ok := oldCopy[ppid]; ok && p.Name != "" {
				parent = p.Name
			} else if n, ok := cacheCopy[ppid]; ok {
				parent = n
			}
			cmd := processCmdline(uint32(pid))
			pi = model.ProcessInfo{
				PID:     pid,
				PPID:    ppid,
				Name:    name,
				Path:    path,
				Cmdline: cmd,
				Parent:  parent,
			}
		}

		// Proses yang berada di bawah pohon proses kawal.exe (atau membawa nama
		// artefak simulasi) dianggap bagian dari simulasi. Tanda ini diteruskan
		// ke event dan alert agar insiden simulasi terpisah dari temuan nyata.
		sim := prevSim[pid] ||
			isDescendantOfSelf(pi.PPID, ownPID, rawMap, oldCopy) ||
			hasSimMarker(pi.Name) || hasSimMarker(pi.Cmdline)
		if sim {
			simNow[pid] = true
			if pi.Flags == nil {
				pi.Flags = []string{"simulasi"}
			}
		}
		newProcs[pid] = pi
		if existed {
			continue
		}

		display := pi.Name
		if display == "" {
			display = "(tanpa nama)"
		}
		summary := fmt.Sprintf("%s (PID %d) dijalankan oleh %s", display, pid, pi.Parent)
		if pi.Parent == "" {
			summary = fmt.Sprintf("%s (PID %d) mulai berjalan", display, pid)
		}
		pm := map[string]any{
			"name":    pi.Name,
			"path":    pi.Path,
			"pid":     pid,
			"ppid":    pi.PPID,
			"cmdline": pi.Cmdline,
			"initial": initial,
		}
		if pi.Parent != "" {
			pm["parent"] = map[string]any{"name": pi.Parent, "pid": pi.PPID}
		}
		if sim {
			pm["simulated"] = true
		}
		events = append(events, model.Event{
			Type:      "process_start",
			Source:    "process",
			PID:       pid,
			PPID:      pi.PPID,
			Summary:   summary,
			Data:      map[string]any{"process": pm},
			Simulated: sim,
		})
	}

	a.mu.Lock()
	a.procs = newProcs
	a.simPIDs = simNow
	for pid := range oldCopy {
		if _, alive := newProcs[pid]; !alive {
			if n := oldCopy[pid].Name; n != "" {
				a.procCache[pid] = n
			}
		}
	}
	for pid, p := range newProcs {
		if p.Name != "" {
			a.procCache[pid] = p.Name
		}
	}
	if len(a.procCache) > 4096 {
		a.procCache = map[int]string{}
		for pid, p := range newProcs {
			if p.Name != "" {
				a.procCache[pid] = p.Name
			}
		}
	}
	a.mu.Unlock()

	for _, ev := range events {
		a.emit(ev, "Proses")
	}
	a.setCollector("Proses", "aktif", fmt.Sprintf("%d proses dipantau", len(newProcs)))
}

// ---------- Kolektor jaringan ----------

func (a *Agent) procNamePath(pid int) (string, string) {
	a.mu.Lock()
	p, ok := a.procs[pid]
	cached := a.procCache[pid]
	a.mu.Unlock()
	if ok && p.Name != "" {
		return p.Name, p.Path
	}
	path := processPath(uint32(pid))
	name := filepath.Base(path)
	if name == "" || name == "." {
		name = cached
	}
	if name == "" {
		return fmt.Sprintf("PID %d", pid), ""
	}
	return name, path
}

func (a *Agent) netLoop(ctx context.Context) {
	prev := map[string]bool{}
	first := true
	scan := func() {
		rows, err := listTCP()
		if err != nil {
			a.setCollector("Jaringan", "error", err.Error())
			a.logThrottled(&a.netErr, "membaca tabel TCP gagal: %v", err)
			return
		}
		ownPID := os.Getpid()
		var events []model.Event
		cur := map[string]bool{}
		list := make([]model.ConnInfo, 0, 64)
		for _, r := range rows {
			if int(r.PID) == ownPID {
				continue
			}
			st := r.State
			isListen := st == "LISTEN"
			isConn := st == "ESTABLISHED" || st == "SYN_SENT"
			if !isListen && !isConn {
				continue
			}
			if isListen && r.LocalPort == 0 {
				continue
			}
			if isConn && (r.RemotePort == 0 || r.RemoteIP == "" || r.RemoteIP == "0.0.0.0" || r.RemoteIP == "::") {
				continue
			}
			pname, ppath := a.procNamePath(int(r.PID))
			ci := model.ConnInfo{
				Proto:      r.Proto,
				LocalIP:    r.LocalIP,
				LocalPort:  r.LocalPort,
				RemoteIP:   r.RemoteIP,
				RemotePort: r.RemotePort,
				State:      st,
				PID:        int(r.PID),
				Process:    pname,
			}
			if isListen {
				ci.RemoteIP = ""
				ci.RemotePort = 0
			}
			simConn := a.isSimPID(int(r.PID)) || hasSimMarker(pname) || hasSimMarker(ppath)
			if simConn {
				ci.Flags = []string{"simulasi"}
			}
			list = append(list, ci)

			key := fmt.Sprintf("%s|%d|%s|%d|%s|%d|%s", r.Proto, r.PID, r.LocalIP, r.LocalPort, r.RemoteIP, r.RemotePort, st)
			cur[key] = true
			if first || prev[key] {
				continue
			}
			procData := map[string]any{"pid": int(r.PID), "name": pname, "path": ppath}
			netData := map[string]any{
				"proto":      r.Proto,
				"local_ip":   r.LocalIP,
				"local_port": r.LocalPort,
				"state":      st,
				"pid":        int(r.PID),
			}
			if isListen {
				events = append(events, model.Event{
					Type:      "net_listen",
					Source:    "network",
					PID:       int(r.PID),
					Summary:   fmt.Sprintf("%s (PID %d) membuka port lokal %s:%d (%s)", pname, r.PID, r.LocalIP, r.LocalPort, r.Proto),
					Data:      map[string]any{"network": netData, "process": procData},
					Simulated: simConn,
				})
			} else {
				netData["remote_ip"] = r.RemoteIP
				netData["remote_port"] = r.RemotePort
				events = append(events, model.Event{
					Type:      "net_connect",
					Source:    "network",
					PID:       int(r.PID),
					Summary:   fmt.Sprintf("%s (PID %d) terhubung ke %s:%d (%s)", pname, r.PID, r.RemoteIP, r.RemotePort, r.Proto),
					Data:      map[string]any{"network": netData, "process": procData},
					Simulated: simConn,
				})
			}
		}
		sort.Slice(list, func(i, j int) bool {
			li, lj := strings.ToLower(list[i].Process), strings.ToLower(list[j].Process)
			if li != lj {
				return li < lj
			}
			if list[i].PID != list[j].PID {
				return list[i].PID < list[j].PID
			}
			if list[i].LocalPort != list[j].LocalPort {
				return list[i].LocalPort < list[j].LocalPort
			}
			if list[i].RemoteIP != list[j].RemoteIP {
				return list[i].RemoteIP < list[j].RemoteIP
			}
			return list[i].RemotePort < list[j].RemotePort
		})
		a.mu.Lock()
		a.conns = list
		a.mu.Unlock()
		prev = cur
		first = false
		for _, ev := range events {
			a.emit(ev, "Jaringan")
		}
		a.setCollector("Jaringan", "aktif", fmt.Sprintf("%d koneksi/port TCP terpantau", len(list)))
	}
	scan()
	t := time.NewTicker(time.Duration(a.Cfg.NetworkPollMS) * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan()
		}
	}
}

// ---------- Kolektor autorun ----------

func splitAutorunID(id string) (location, name string) {
	parts := strings.SplitN(id, "|", 3)
	if len(parts) < 2 {
		return "", id
	}
	switch parts[0] {
	case "reg":
		if len(parts) == 3 {
			return parts[1], parts[2]
		}
		return parts[1], ""
	case "startup":
		return "Startup", filepath.Base(parts[1])
	default:
		return parts[0], parts[len(parts)-1]
	}
}

func (a *Agent) autorunLoop(ctx context.Context) {
	prev := map[string]string{}
	first := true
	// Entri autostart milik Kawal sendiri (kawal autostart enable) tetap
	// ditampilkan di daftar autorun, tetapi tidak dianggap ancaman dan tidak
	// menghasilkan event/alert baru.
	selfExe, _ := autostart.Executable()
	scan := func() {
		items, err := collectAutoruns()
		if err != nil {
			a.setCollector("Autorun", "error", err.Error())
			return
		}
		cur := make(map[string]string, len(items))
		list := make([]model.Autorun, 0, len(items))
		var events []model.Event
		now := time.Now()
		for _, it := range items {
			au := it.Autorun
			au.UpdatedAt = now
			list = append(list, au)
			cur[au.ID] = au.Command
			if autostart.IsOwnAutorun(selfExe, au.Location, au.Name, au.Command) {
				continue
			}
			oldCmd, existed := prev[au.ID]
			if !first && existed && oldCmd == au.Command {
				continue
			}
			verb := "Autorun baru"
			if first {
				verb = "Autorun (pemindaian awal)"
			} else if existed {
				verb = "Autorun berubah"
			}
			events = append(events, model.Event{
				Type:    "autorun_added",
				Source:  "autorun",
				Summary: fmt.Sprintf("%s: %s → %s", verb, au.Name, au.Command),
				Data: map[string]any{"autorun": map[string]any{
					"location": au.Location,
					"name":     au.Name,
					"command":  au.Command,
					"file":     it.File,
					"initial":  first,
					"flagged":  au.Flagged,
					"reason":   au.Reason,
				}},
			})
		}
		if !first {
			for id, cmd := range prev {
				if _, ok := cur[id]; ok {
					continue
				}
				loc, name := splitAutorunID(id)
				if autostart.IsOwnAutorun(selfExe, loc, name, cmd) {
					continue
				}
				events = append(events, model.Event{
					Type:    "autorun_removed",
					Source:  "autorun",
					Summary: fmt.Sprintf("Autorun dihapus: %s (%s)", name, loc),
					Data: map[string]any{"autorun": map[string]any{
						"location": loc,
						"name":     name,
						"command":  cmd,
						"initial":  false,
					}},
				})
			}
		}
		prev = cur
		first = false
		a.mu.Lock()
		a.autoruns = list
		a.mu.Unlock()
		for _, ev := range events {
			a.emit(ev, "Autorun")
		}
		a.setCollector("Autorun", "aktif", fmt.Sprintf("%d entri startup dipantau", len(list)))
	}
	scan()
	t := time.NewTicker(2500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan()
		}
	}
}

// ---------- Kolektor integritas berkas (FIM) ----------

type fileState struct {
	path string
	size int64
	mod  int64
}

func (a *Agent) fimDirs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		if d == "" {
			return
		}
		d = filepath.Clean(d)
		st, err := os.Stat(d)
		if err != nil || !st.IsDir() {
			return
		}
		k := strings.ToLower(d)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, d)
	}
	add(userStartupDir())
	add(commonStartupDir())
	for _, d := range a.Cfg.FIMPaths {
		add(d)
	}
	return out
}

func scanDirs(dirs []string) map[string]fileState {
	out := map[string]fileState{}
	for _, root := range dirs {
		rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			depth := strings.Count(filepath.Clean(path), string(os.PathSeparator)) - rootDepth
			if d.IsDir() {
				if depth >= 3 {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			out[strings.ToLower(path)] = fileState{path: path, size: info.Size(), mod: info.ModTime().UnixNano()}
			return nil
		})
	}
	return out
}

func fileEvent(action, path string, size int64) model.Event {
	dir := filepath.Dir(path)
	name := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(path))
	verb := map[string]string{"created": "dibuat", "modified": "diubah", "deleted": "dihapus"}[action]
	if verb == "" {
		verb = action
	}
	return model.Event{
		Type:    "file_change",
		Source:  "fim",
		Summary: fmt.Sprintf("File %s: %s (%s)", verb, name, dir),
		Data: map[string]any{"file": map[string]any{
			"path":   path,
			"dir":    dir,
			"name":   name,
			"ext":    ext,
			"action": action,
			"size":   size,
		}},
	}
}

func (a *Agent) fimLoop(ctx context.Context) {
	dirs := a.fimDirs()
	if len(dirs) == 0 {
		a.setCollector("Integritas File", "nonaktif", "tidak ada folder dipantau")
		return
	}
	first := true
	var prev map[string]fileState
	scan := func() {
		cur := scanDirs(dirs)
		if first {
			prev = cur
			first = false
			a.setCollector("Integritas File", "aktif", fmt.Sprintf("%d folder, %d berkas dipantau", len(dirs), len(cur)))
			return
		}
		var events []model.Event
		count := 0
		for k, st := range cur {
			old, ok := prev[k]
			if !ok {
				if count < 60 {
					events = append(events, fileEvent("created", st.path, st.size))
					count++
				}
			} else if old.size != st.size || old.mod != st.mod {
				if count < 60 {
					events = append(events, fileEvent("modified", st.path, st.size))
					count++
				}
			}
		}
		for k, old := range prev {
			if _, ok := cur[k]; !ok {
				if count < 60 {
					events = append(events, fileEvent("deleted", old.path, 0))
					count++
				}
			}
		}
		prev = cur
		for _, ev := range events {
			a.emit(ev, "Integritas File")
		}
		a.setCollector("Integritas File", "aktif", fmt.Sprintf("%d folder, %d berkas dipantau", len(dirs), len(cur)))
	}
	scan()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan()
		}
	}
}
