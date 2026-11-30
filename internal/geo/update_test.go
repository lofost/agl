// internal/geo/update_test.go
package geo

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type testLog struct {
	mu   sync.Mutex
	recs []string
}

func (l *testLog) fn(event, level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recs = append(l.recs, event)
}

func (l *testLog) has(event string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.recs {
		if e == event {
			return true
		}
	}
	return false
}

type geoServer struct {
	*httptest.Server
	mu      sync.Mutex
	digests map[string]string
	hits    map[string]int
	stale   bool
	bad     bool
}

func (g *geoServer) setStale(v bool) { g.mu.Lock(); g.stale = v; g.mu.Unlock() }
func (g *geoServer) setBad(v bool)   { g.mu.Lock(); g.bad = v; g.mu.Unlock() }
func (g *geoServer) hit(name string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hits[name]
}

func newGeoServer(tb testing.TB) *geoServer {
	tb.Helper()
	raws := map[string]string{
		"dbip-city-ipv4.csv.gz": cityCSVv4,
		"dbip-city-ipv6.csv.gz": cityCSVv6,
		"origin-asn-ipv4.csv":   asnCSVv4,
		"origin-asn-ipv6.csv":   asnCSVv6,
	}
	payloads := make(map[string][]byte, len(raws))
	gs := &geoServer{digests: map[string]string{}, hits: map[string]int{}}
	for _, sf := range geoSources {
		if sf.gzip {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write([]byte(raws[sf.name])); err != nil {
				tb.Fatal(err)
			}
			zw.Close()
			payloads[sf.name] = buf.Bytes()
		} else {
			payloads[sf.name] = []byte(raws[sf.name])
		}
		sum := sha256.Sum256(payloads[sf.name])
		gs.digests[sf.name] = hex.EncodeToString(sum[:])
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/latest/")
		gs.mu.Lock()
		gs.hits[name]++
		gs.mu.Unlock()
		b, ok := payloads[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/checksum/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/checksum/"), ".sha256")
		gs.mu.Lock()
		d := gs.digests[name]
		if gs.stale {
			d = strings.Repeat("0", 64)
		}
		gs.mu.Unlock()
		fmt.Fprintf(w, "%s  %s\n", d, name)
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		type asset struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		}
		gs.mu.Lock()
		defer gs.mu.Unlock()
		assets := make([]asset, 0, len(geoSources))
		for _, sf := range geoSources {
			d := gs.digests[sf.name]
			if gs.bad && sf.name == "dbip-city-ipv4.csv.gz" {
				d = strings.Repeat("1", 64)
			}
			assets = append(assets, asset{Name: sf.name, Digest: "sha256:" + d})
		}
		// Чужой ассет релиза: не должен попасть в квитанцию.
		assets = append(assets, asset{Name: "unrelated-file.csv", Digest: "sha256:" + strings.Repeat("a", 64)})
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"assets": assets})
	})
	gs.Server = httptest.NewServer(mux)
	tb.Cleanup(gs.Close)
	return gs
}

func updateCfg(dir string, gs *geoServer, lg *testLog) Config {
	return Config{
		DataDir:  dir,
		Mode:     ModeFull,
		Log:      lg.fn,
		LockPath: filepath.Join(dir, "geo.lock"),
		BaseURL:  gs.URL,
		APIURL:   gs.URL + "/api",
	}
}

func TestRunUpdateSuccess(t *testing.T) {
	gs := newGeoServer(t)
	var lg testLog
	dir := t.TempDir()
	if err := RunUpdate(updateCfg(dir, gs, &lg)); err != nil {
		t.Fatal(err)
	}
	rec, err := loadReceipt(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rec.CityRows != 3 || rec.ASNRows != 3 || rec.CountryRows != 3 {
		t.Fatalf("receipt rows: %+v", rec)
	}
	if rec.BinBytes <= 0 || len(rec.Digests) != 4 {
		t.Fatalf("receipt: %+v", rec)
	}
	db, err := loadDatabase(filepath.Join(dir, "geo.bin"), ModeFull)
	if err != nil {
		t.Fatal(err)
	}
	swap(db)
	t.Cleanup(ResetForTest)
	if got := LookupFull("1.0.0.42"); got.City != "Sofia" || got.Country != "Bulgaria" {
		t.Fatalf("lookup after update: %+v", got)
	}
	if !lg.has("geo.update_success") {
		t.Fatal("no success event")
	}
}

func TestRunUpdateSkipUnchanged(t *testing.T) {
	gs := newGeoServer(t)
	var lg testLog
	dir := t.TempDir()
	cfg := updateCfg(dir, gs, &lg)
	if err := RunUpdate(cfg); err != nil {
		t.Fatal(err)
	}
	if err := RunUpdate(cfg); err != nil {
		t.Fatal(err)
	}
	if !lg.has("geo.update_skip") {
		t.Fatal("second run must skip")
	}
	if n := gs.hit("dbip-city-ipv4.csv.gz"); n != 1 {
		t.Fatalf("city downloaded %d times, want 1", n)
	}
}

func TestRunUpdateHashMismatch(t *testing.T) {
	gs := newGeoServer(t)
	gs.setBad(true)
	var lg testLog
	dir := t.TempDir()
	if err := RunUpdate(updateCfg(dir, gs, &lg)); err == nil {
		t.Fatal("hash mismatch must fail")
	}
	if !lg.has("geo.hash_mismatch") {
		t.Fatal("no hash_mismatch event")
	}
	if _, err := os.Stat(filepath.Join(dir, "geo.bin")); err == nil {
		t.Fatal("bad build must not be installed")
	}
	if _, err := os.Stat(filepath.Join(dir, "geo.bin.stage")); err == nil {
		t.Fatal("staging must be removed")
	}
}

func TestRunUpdatePreservesOldBin(t *testing.T) {
	gs := newGeoServer(t)
	var lg testLog
	dir := t.TempDir()
	cfg := updateCfg(dir, gs, &lg)
	if err := RunUpdate(cfg); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "geo.bin")
	good, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	gs.setBad(true)
	// меняем данные, чтобы digest не совпал с квитанцией и цикл пошёл в сборку
	gs.mu.Lock()
	gs.digests["origin-asn-ipv6.csv"] = strings.Repeat("2", 64)
	gs.mu.Unlock()
	if err := RunUpdate(cfg); err == nil {
		t.Fatal("must fail")
	}
	after, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(good, after) {
		t.Fatal("old base must survive failed update")
	}
}

func TestRunUpdateAnomalyGuard(t *testing.T) {
	gs := newGeoServer(t)
	var lg testLog
	dir := t.TempDir()
	if err := saveReceipt(dir, Receipt{CityRows: 100000, ASNRows: 100000}); err != nil {
		t.Fatal(err)
	}
	if err := RunUpdate(updateCfg(dir, gs, &lg)); err == nil {
		t.Fatal("anomaly must be rejected")
	}
	if !lg.has("geo.anomaly_reject") {
		t.Fatal("no anomaly event")
	}
}

func TestChecksumMismatchIsAdvisory(t *testing.T) {
	gs := newGeoServer(t)
	gs.setStale(true)
	var lg testLog
	dir := t.TempDir()
	if err := RunUpdate(updateCfg(dir, gs, &lg)); err != nil {
		t.Fatalf("stale upstream .sha256 must not block update: %v", err)
	}
	if !lg.has("geo.checksum_mismatch") {
		t.Fatal("mismatch must be logged")
	}
}

func TestUpdateLockBusy(t *testing.T) {
	gs := newGeoServer(t)
	var lg testLog
	dir := t.TempDir()
	cfg := updateCfg(dir, gs, &lg)
	unlock, err := acquireUpdateLock(cfg.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := RunUpdate(cfg); err == nil {
		t.Fatal("concurrent update must be rejected")
	}
	if !lg.has("geo.update_busy") {
		t.Fatal("no busy event")
	}
}
