//go:build windows

// Kawal — Security Monitor untuk Windows.
// Satu biner dengan tiga mode: all-in-one (run), server saja, dan agen.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/thomashendersen5-spec/kawal/internal/agent"
	"github.com/thomashendersen5-spec/kawal/internal/model"
	"github.com/thomashendersen5-spec/kawal/internal/rules"
	"github.com/thomashendersen5-spec/kawal/internal/server"
	"golang.org/x/sys/windows"
)

const version = "0.1.2"

const usageText = `Kawal v` + version + ` — Security Monitor untuk Windows

Pemakaian:
  kawal [run] [opsi]             Jalankan server + agen + dasbor lokal (default)
  kawal server [opsi]            Jalankan server + dasbor saja (tanpa kolektor)
  kawal agent [opsi]             Jalankan agen dan kirim telemetri ke server
  kawal simulate [id]            Jalankan simulasi serangan jinak lewat server lokal
  kawal rules check [folder]     Validasi aturan YAML kustom
  kawal autostart [aksi]         Mulai otomatis saat login: status|enable|disable
  kawal version                  Tampilkan versi
  kawal help                     Tampilkan bantuan ini

Opsi:
  --listen addr    Alamat dasbor, mis. 127.0.0.1:8787 (default dari config.json)
  --data dir       Folder data (default %LOCALAPPDATA%\Kawal)
  --server url     URL server untuk mode agent / simulate (default http://127.0.0.1:8787)
  --no-open        Jangan buka peramban otomatis saat server/dasbor dimulai

Contoh:
  kawal                                  # mode all-in-one, buka http://127.0.0.1:8787
  kawal --no-open --listen 127.0.0.1:9000
  kawal simulate encoded-powershell
  kawal agent --server http://192.168.1.10:8787
  kawal autostart enable         # daftarkan agar mulai otomatis saat login Windows
`

func main() {
	os.Exit(realMain(os.Args[1:]))
}

// splitArgs memisahkan opsi dari argumen posisional sehingga opsi boleh
// ditulis di mana saja, mis. `kawal simulate encoded-powershell --server URL`.
func splitArgs(args []string) (flagArgs, posArgs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			hasVal := strings.Contains(name, "=")
			if hasVal {
				name = name[:strings.Index(name, "=")]
			}
			if !hasVal && (name == "listen" || name == "data" || name == "server") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return flagArgs, posArgs
}

func realMain(rawArgs []string) int {
	cmd := "run"
	args := rawArgs
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = strings.ToLower(args[0])
		args = args[1:]
	}

	flagArgs, posArgs := splitArgs(args)
	posArg := func(i int) string {
		if i < len(posArgs) {
			return posArgs[i]
		}
		return ""
	}

	fs := flag.NewFlagSet("kawal", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { fmt.Print(usageText) }
	var (
		listenFlag = fs.String("listen", "", "alamat dasbor")
		dataFlag   = fs.String("data", "", "folder data")
		serverFlag = fs.String("server", "", "URL server")
		noOpen     = fs.Bool("no-open", false, "jangan buka peramban")
	)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	dataDir := resolveDataDir(*dataFlag)

	switch cmd {
	case "help", "bantuan":
		fmt.Print(usageText)
		return 0
	case "version", "versi":
		fmt.Printf("Kawal v%s\n", version)
		return 0
	case "run":
		return runAllInOne(dataDir, *listenFlag, *noOpen)
	case "server":
		return runServerOnly(dataDir, *listenFlag, *noOpen)
	case "agent":
		return runAgent(dataDir, *serverFlag)
	case "simulate", "simulasi":
		return runSimulateCLI(*serverFlag, posArg(0))
	case "rules", "aturan":
		return runRulesCLI(dataDir, posArg(0), posArg(1))
	case "autostart", "mulai-otomatis":
		return runAutostartCLI(posArg(0))
	default:
		fmt.Fprintf(os.Stderr, "Perintah tidak dikenal: %s\n\n", cmd)
		fmt.Print(usageText)
		return 2
	}
}

func resolveDataDir(flagVal string) string {
	if strings.TrimSpace(flagVal) != "" {
		return flagVal
	}
	if ld := os.Getenv("LOCALAPPDATA"); ld != "" {
		return filepath.Join(ld, "Kawal")
	}
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "Kawal")
	}
	return filepath.Join(".", "kawal-data")
}

func setupLogFile(dataDir string) func() {
	_ = os.MkdirAll(dataDir, 0o755)
	f, err := os.OpenFile(filepath.Join(dataDir, "kawal.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return func() {}
	}
	log.SetOutput(io.MultiWriter(os.Stdout, f))
	return func() { _ = f.Close() }
}

func loadConfig(dataDir, listenFlag, serverFlag string, applyListen bool) (model.Config, error) {
	cfg, err := model.LoadConfig(dataDir)
	if err != nil {
		return cfg, fmt.Errorf("membaca config: %w", err)
	}
	if applyListen && strings.TrimSpace(listenFlag) != "" {
		cfg.Listen = strings.TrimSpace(listenFlag)
	}
	if strings.TrimSpace(serverFlag) != "" {
		cfg.Server = strings.TrimSpace(serverFlag)
	}
	return cfg, nil
}

// baseURLFromAddr mengubah alamat listen (mis. ":8787") menjadi URL lokal.
func baseURLFromAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// baseURLFromListener mengubah alamat listener menjadi URL yang bisa diakses lokal.
func baseURLFromListener(addr net.Addr) string {
	return baseURLFromAddr(addr.String())
}

// probeKawal memeriksa apakah sudah ada server Kawal yang aktif di baseURL.
// Mengembalikan versi server bila ada, atau false bila alamat itu bukan Kawal.
func probeKawal(baseURL string) (string, bool) {
	client := &http.Client{Timeout: 900 * time.Millisecond}
	resp, err := client.Get(baseURL + "/api/health")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var h struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&h); err != nil || h.Status != "ok" {
		return "", false
	}
	return h.Version, true
}

// handleListenError dipakai bila port sudah terpakai. Jika yang menempati
// alamat itu adalah server Kawal, instance yang sudah berjalan dipakai ulang
// (dasbor dibuka bila diizinkan) sehingga klik ganda kawal.exe tidak gagal.
func handleListenError(cfg model.Config, err error, noOpen bool) int {
	probeURL := baseURLFromAddr(cfg.Listen)
	if ver, ok := probeKawal(probeURL); ok {
		log.Printf("Kawal v%s sudah berjalan di %s", ver, probeURL)
		log.Printf("membuka dasbor yang sudah ada (tidak menjalankan instance kedua)")
		openIfNeeded(probeURL, cfg.AutoOpen, noOpen)
		return 0
	}
	log.Printf("gagal membuka alamat %s: %v", cfg.Listen, err)
	return 1
}

func openBrowser(url string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func simInfos() []server.SimulationInfo {
	defs := agent.Simulations()
	out := make([]server.SimulationInfo, 0, len(defs))
	for _, d := range defs {
		out = append(out, server.SimulationInfo{
			ID:          d.Meta.ID,
			Title:       d.Meta.Title,
			Description: d.Meta.Description,
			Technique:   d.Meta.Technique,
		})
	}
	return out
}

func pruneLoop(ctx context.Context, srv *server.Server, days int) {
	if days < 1 {
		days = 14
	}
	run := func() {
		if n, err := srv.Prune(days); err != nil {
			log.Printf("pembersihan data lama gagal: %v", err)
		} else if n > 0 {
			log.Printf("retensi %d hari: %d event/alert lama dihapus", days, n)
		}
	}
	run()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

func openIfNeeded(baseURL string, autoOpen, noOpen bool) {
	if autoOpen && !noOpen {
		log.Printf("membuka dasbor di peramban: %s", baseURL)
		openBrowser(baseURL)
	}
}

// startHTTP membungkus listener yang sudah siap menjadi http.Server yang berjalan.
func startHTTP(ln net.Listener, handler http.Handler) *http.Server {
	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server HTTP berhenti: %v", err)
		}
	}()
	return httpSrv
}

func runAllInOne(dataDir, listenFlag string, noOpen bool) int {
	closeLog := setupLogFile(dataDir)
	defer closeLog()

	cfg, err := loadConfig(dataDir, listenFlag, "", true)
	if err != nil {
		log.Printf("gagal memulai: %v", err)
		return 1
	}
	rulesDir := filepath.Join(dataDir, "rules")
	_ = os.MkdirAll(rulesDir, 0o755)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return handleListenError(cfg, err, noOpen)
	}
	baseURL := baseURLFromListener(ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(server.Options{
		Version:  version,
		DataDir:  dataDir,
		RulesDir: rulesDir,
		SimInfos: simInfos(),
		Simulate: func(id string) error {
			def, ok := agent.FindSimulation(id)
			if !ok {
				return fmt.Errorf("skenario %q tidak ditemukan", id)
			}
			go def.Run(agent.SimEnv{BaseURL: baseURL, Logf: log.Printf})
			return nil
		},
		AutoPrune: true,
		Logf:      log.Printf,
	})
	if err != nil {
		_ = ln.Close()
		log.Printf("gagal memulai server: %v", err)
		return 1
	}
	defer srv.Close()

	httpSrv := startHTTP(ln, srv.Handler())

	ag := agent.New(baseURL, cfg, version, log.Printf)
	go func() {
		if err := ag.Run(ctx); err != nil {
			log.Printf("agen berhenti: %v", err)
		}
	}()

	log.Printf("Kawal v%s — Security Monitor untuk Windows", version)
	log.Printf("dasbor  : %s", baseURL)
	log.Printf("data    : %s", dataDir)
	log.Printf("database: %s", srv.StorePath())
	log.Printf("aturan  : %d dimuat (folder kustom: %s)", srv.RuleCount(), rulesDir)
	log.Printf("agen    : aktif (mode all-in-one), host %s", hostname())
	log.Printf("tekan Ctrl+C untuk berhenti")

	go pruneLoop(ctx, srv, cfg.RetentionDays)
	openIfNeeded(baseURL, cfg.AutoOpen, noOpen)

	<-ctx.Done()
	log.Printf("menghentikan Kawal…")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Printf("Kawal dihentikan.")
	return 0
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return h
}

func runServerOnly(dataDir, listenFlag string, noOpen bool) int {
	closeLog := setupLogFile(dataDir)
	defer closeLog()

	cfg, err := loadConfig(dataDir, listenFlag, "", true)
	if err != nil {
		log.Printf("gagal memulai: %v", err)
		return 1
	}
	rulesDir := filepath.Join(dataDir, "rules")
	_ = os.MkdirAll(rulesDir, 0o755)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return handleListenError(cfg, err, noOpen)
	}
	baseURL := baseURLFromListener(ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(server.Options{
		Version:   version,
		DataDir:   dataDir,
		RulesDir:  rulesDir,
		SimInfos:  simInfos(),
		AutoPrune: true,
		Logf:      log.Printf,
	})
	if err != nil {
		_ = ln.Close()
		log.Printf("gagal memulai server: %v", err)
		return 1
	}
	defer srv.Close()

	httpSrv := startHTTP(ln, srv.Handler())

	log.Printf("Kawal v%s — mode server (tanpa agen)", version)
	log.Printf("dasbor  : %s", baseURL)
	log.Printf("database: %s", srv.StorePath())
	log.Printf("aturan  : %d dimuat", srv.RuleCount())
	log.Printf("agen    : tidak aktif — jalankan `kawal agent --server %s` di mesin target", baseURL)
	log.Printf("tekan Ctrl+C untuk berhenti")

	go pruneLoop(ctx, srv, cfg.RetentionDays)
	openIfNeeded(baseURL, cfg.AutoOpen, noOpen)

	<-ctx.Done()
	log.Printf("menghentikan Kawal…")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Printf("Kawal dihentikan.")
	return 0
}

func runAgent(dataDir, serverFlag string) int {
	cfg, err := loadConfig(dataDir, "", serverFlag, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gagal memuat config: %v\n", err)
		return 1
	}
	target := cfg.Server
	if strings.TrimSpace(target) == "" {
		target = "http://" + cfg.Listen
	}
	target = strings.TrimRight(strings.TrimSpace(target), "/")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ag := agent.New(target, cfg, version, log.Printf)
	fmt.Printf("Kawal v%s — agen aktif, mengirim ke %s (host %s)\n", version, target, hostname())
	fmt.Println("tekan Ctrl+C untuk berhenti")
	if err := ag.Run(ctx); err != nil {
		log.Printf("agen berhenti: %v", err)
		return 1
	}
	fmt.Println("agen dihentikan.")
	return 0
}

func runSimulateCLI(serverFlag, id string) int {
	base := strings.TrimRight(strings.TrimSpace(serverFlag), "/")
	if base == "" {
		base = "http://127.0.0.1:8787"
	}
	client := &http.Client{Timeout: 10 * time.Second}

	if id == "" || id == "list" || id == "--list" {
		fmt.Println("Skenario simulasi jinak yang tersedia:")
		resp, err := client.Get(base + "/api/simulations")
		if err == nil {
			defer resp.Body.Close()
			var out struct {
				Available   bool                    `json:"available"`
				Simulations []server.SimulationInfo `json:"simulations"`
			}
			if json.NewDecoder(resp.Body).Decode(&out) == nil && len(out.Simulations) > 0 {
				for _, s := range out.Simulations {
					fmt.Printf("  %-26s %s\n", s.ID, s.Title)
					fmt.Printf("  %-26s %s\n", "", s.Description)
				}
				if !out.Available {
					fmt.Println("\nCatatan: server berjalan tanpa agen; simulasi hanya tersedia pada mode all-in-one (`kawal`).")
				}
				fmt.Println("\nJalankan: kawal simulate <id>")
				return 0
			}
		}
		for _, d := range agent.Simulations() {
			fmt.Printf("  %-26s %s\n", d.Meta.ID, d.Meta.Title)
			fmt.Printf("  %-26s %s\n", "", d.Meta.Description)
		}
		fmt.Println("\nJalankan: kawal simulate <id>")
		return 0
	}

	body, _ := json.Marshal(map[string]string{"id": id})
	resp, err := client.Post(base+"/api/simulate", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Tidak dapat menghubungi server di %s: %v\n", base, err)
		fmt.Fprintln(os.Stderr, "Pastikan Kawal sedang berjalan (kawal / kawal run) atau gunakan --server <url>.")
		return 1
	}
	defer resp.Body.Close()
	var out struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK || !out.OK {
		msg := out.Error
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		fmt.Fprintf(os.Stderr, "Gagal menjalankan simulasi: %s\n", msg)
		return 1
	}
	fmt.Println(out.Message)
	return 0
}

func runRulesCLI(dataDir, sub, dirArg string) int {
	sub = strings.ToLower(strings.TrimSpace(sub))
	if sub == "" {
		sub = "check"
	}
	if sub != "check" && sub != "periksa" && sub != "list" && sub != "daftar" {
		fmt.Fprintf(os.Stderr, "Subperintah rules tidak dikenal: %s\nGunakan: kawal rules check [folder]\n", sub)
		return 2
	}
	dir := filepath.Join(dataDir, "rules")
	if strings.TrimSpace(dirArg) != "" {
		dir = dirArg
	}
	e := rules.New()
	n, err := e.Reload(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Aturan tidak valid: %v\n", err)
		return 1
	}
	custom := 0
	for _, r := range e.List() {
		if !r.Builtin {
			custom++
		}
	}
	fmt.Printf("OK: %d aturan valid (%d bawaan, %d kustom dari %s)\n", n, n-custom, custom, dir)
	if sub == "list" || sub == "daftar" {
		for _, r := range e.List() {
			src := "bawaan"
			if !r.Builtin {
				src = "kustom"
			}
			fmt.Printf("  [%s] %-32s %s (%s)\n", strings.ToUpper(r.Severity), r.ID, r.Title, src)
		}
	}
	return 0
}
