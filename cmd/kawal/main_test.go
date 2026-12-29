//go:build windows

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/thomashendersen5-spec/kawal/internal/model"
)

func TestBaseURLFromAddr(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8787": "http://127.0.0.1:8787",
		":8787":          "http://127.0.0.1:8787",
		"0.0.0.0:9000":   "http://127.0.0.1:9000",
		"[::]:9000":      "http://127.0.0.1:9000",
		"localhost:8787": "http://localhost:8787",
	}
	for in, want := range cases {
		if got := baseURLFromAddr(in); got != want {
			t.Errorf("baseURLFromAddr(%q) = %q, ingin %q", in, got, want)
		}
	}
}

func TestProbeKawal(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		switch mode {
		case "ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","version":"9.9.9"}`))
		case "notkawal":
			_, _ = w.Write([]byte(`{"hello":"world"}`))
		case "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html>bukan Kawal</html>`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	mode = "ok"
	if ver, ok := probeKawal(srv.URL); !ok || ver != "9.9.9" {
		t.Fatalf("probeKawal saat sehat = (%q, %v), ingin (9.9.9, true)", ver, ok)
	}
	for _, m := range []string{"notkawal", "html", "error"} {
		mode = m
		if ver, ok := probeKawal(srv.URL); ok {
			t.Fatalf("probeKawal mode %s seharusnya gagal, dapat versi %q", m, ver)
		}
	}
	if _, ok := probeKawal("http://127.0.0.1:1"); ok {
		t.Fatal("probeKawal ke port tertutup seharusnya gagal")
	}
}

func TestHandleListenError(t *testing.T) {
	// Bila alamat sudah dipakai server Kawal, instance kedua memakai server
	// yang ada dan keluar dengan kode 0.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","version":"1.2.3"}`))
	}))
	defer srv.Close()
	cfg := model.Config{Listen: srv.Listener.Addr().String()}
	if code := handleListenError(cfg, fmt.Errorf("port terpakai"), true); code != 0 {
		t.Fatalf("handleListenError dengan server Kawal aktif = %d, ingin 0", code)
	}

	// Port yang tidak melayani Kawal tetap dianggap gagal.
	cfg.Listen = "127.0.0.1:1"
	if code := handleListenError(cfg, fmt.Errorf("port terpakai"), true); code != 1 {
		t.Fatalf("handleListenError pada port non-Kawal = %d, ingin 1", code)
	}
}
