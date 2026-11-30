// internal/geo/update.go
// Сетевой воркер обновления geo-базы. Только stdlib.
// Целостность: digest GitHub API (primary) + .sha256 апстрима (совещательная кросс-проверка).
// Fail-closed: сборка в staging, сверка хешей и anomaly-guard ДО POSIX-подмены.
package geo

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	defaultDataDir = "/var/lib/amberguard/geo"
	defaultBaseURL = "https://github.com/sapics/ip-location-db/releases/download"
	defaultAPIURL  = "https://api.github.com/repos/sapics/ip-location-db/releases/tags/latest"

	maxCompressedBytes   = 300 << 20 // потолок скачанного файла
	maxDecompressedBytes = 1 << 30   // потолок распакованного (gzip-бомба)
	maxAPIResponseBytes  = 8 << 20
	maxChecksumBytes     = 4 << 10
)

type sourceFile struct {
	name string
	gzip bool
}

// geoSources — порядок фиксирован: city v4, city v6, asn v4, asn v6.
var geoSources = []sourceFile{
	{"dbip-city-ipv4.csv.gz", true},
	{"dbip-city-ipv6.csv.gz", true},
	{"origin-asn-ipv4.csv", false},
	{"origin-asn-ipv6.csv", false},
}

// Receipt — квитанция обновления (состояние, не конфиг).
type Receipt struct {
	FormatVersion int               `json:"format_version"`
	LastCheck     time.Time         `json:"last_check"`
	LastSuccess   time.Time         `json:"last_success"`
	Digests       map[string]string `json:"digests"`
	CityRows      int               `json:"city_rows"`
	ASNRows       int               `json:"asn_rows"`
	CountryRows   int               `json:"country_rows"`
	PoolStrings   int               `json:"pool_strings"`
	MergedCity    int               `json:"merged_city"`
	MergedASN     int               `json:"merged_asn"`
	BrokenCity    int               `json:"broken_city"`
	BrokenASN     int               `json:"broken_asn"`
	BinBytes      int64             `json:"bin_bytes"`
	Source        string            `json:"source"`
}

// cappedReader: жёсткий потолок потока. Превышение — ошибка, а не тихое усечение.
type cappedReader struct {
	r         io.Reader
	remaining int64
	name      string
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, fmt.Errorf("geo: %s size limit exceeded", c.name)
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	return n, err
}

type fetchedSource struct {
	name  string
	body  io.ReadCloser
	raw   io.Reader // capped + tee(sha256)
	plain io.Reader // поток, который ест билдер
	gz    *gzip.Reader
	h     hash.Hash
	want  string
}

func (f *fetchedSource) close() {
	if f.gz != nil {
		f.gz.Close()
	}
	if f.body != nil {
		f.body.Close()
	}
}

// verify: доедаем остаток сжатого потока и сверяем sha256 с digest API.
func (f *fetchedSource) verify() error {
	if _, err := io.Copy(io.Discard, f.raw); err != nil {
		return fmt.Errorf("geo: %s drain: %w", f.name, err)
	}
	got := hex.EncodeToString(f.h.Sum(nil))
	if !strings.EqualFold(got, f.want) {
		return fmt.Errorf("geo: %s sha256 mismatch: got %s want %s", f.name, got, f.want)
	}
	return nil
}

// lazySource открывает HTTP-поток при первом чтении: билдер ест источники по очереди.
type lazySource struct {
	open   func() (io.Reader, error)
	r      io.Reader
	opened bool
	err    error
}

func (l *lazySource) Read(p []byte) (int, error) {
	if !l.opened {
		l.opened = true
		l.r, l.err = l.open()
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.r.Read(p)
}

func openSource(c *http.Client, base, name string, gz bool, want string) (*fetchedSource, error) {
	req, err := http.NewRequest(http.MethodGet, base+"/latest/"+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "agl-geo")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("geo: %s http status %d", name, resp.StatusCode)
	}
	h := sha256.New()
	raw := io.TeeReader(&cappedReader{r: resp.Body, remaining: maxCompressedBytes, name: name}, h)
	f := &fetchedSource{name: name, body: resp.Body, raw: raw, h: h, want: want}
	if gz {
		zr, errGz := gzip.NewReader(raw)
		if errGz != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("geo: %s gzip: %w", name, errGz)
		}
		f.gz = zr
		f.plain = &cappedReader{r: zr, remaining: maxDecompressedBytes, name: name + " (inflated)"}
	} else {
		f.plain = raw
	}
	return f, nil
}

// fetchDigests — первичный источник истины: sha256, вычисленный GitHub при загрузке ассета.
func fetchDigests(c *http.Client, apiURL string) (map[string]string, error) {
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "agl-geo")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("geo: release api status %d", resp.StatusCode)
	}
	var payload struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponseBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("geo: release api decode: %w", err)
	}
	// Берём digest ТОЛЬКО наших четырёх источников: релиз содержит ~130 ассетов,
	// чужие хеши раздували квитанцию и не несли смысла для нашей сборки.
	want := make(map[string]bool, len(geoSources))
	for _, s := range geoSources {
		want[s.name] = true
	}
	out := make(map[string]string, len(geoSources))
	for _, a := range payload.Assets {
		if want[a.Name] && strings.HasPrefix(a.Digest, "sha256:") {
			out[a.Name] = strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	for _, s := range geoSources {
		if out[s.name] == "" {
			return nil, fmt.Errorf("geo: no sha256 digest for %s in release api", s.name)
		}
	}
	return out, nil
}

// crossCheckChecksums — .sha256 апстрима совещателен: у dbip-city он протухает
// (проверено эмпирически), поэтому расхождение — WARNING, а не отказ.
func crossCheckChecksums(c *http.Client, cfg Config, digests map[string]string) {
	for _, s := range geoSources {
		req, err := http.NewRequest(http.MethodGet, cfg.BaseURL+"/checksum/"+s.name+".sha256", nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "agl-geo")
		resp, err := c.Do(req)
		if err != nil {
			logf(cfg, "geo.checksum_unavailable", "WARNING", s.name+": "+err.Error())
			continue
		}
		body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBytes))
		resp.Body.Close()
		if errRead != nil || resp.StatusCode != http.StatusOK {
			logf(cfg, "geo.checksum_unavailable", "WARNING", s.name)
			continue
		}
		pub := strings.TrimSpace(strings.SplitN(string(body), " ", 2)[0])
		if pub == "" {
			continue
		}
		if !strings.EqualFold(pub, digests[s.name]) {
			logf(cfg, "geo.checksum_mismatch", "WARNING",
				fmt.Sprintf("%s: upstream .sha256=%s api digest=%s (using api)", s.name, pub, digests[s.name]))
		}
	}
}

func receiptPath(dir string) string { return filepath.Join(dir, "geo_receipt.json") }

func loadReceipt(dir string) (Receipt, error) {
	var r Receipt
	b, err := os.ReadFile(receiptPath(dir))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// LoadReceipt — квитанция активного каталога (для TUI/панели).
func LoadReceipt() (Receipt, error) {
	cfgMu.Lock()
	dir := activeCfg.DataDir
	cfgMu.Unlock()
	if dir == "" {
		dir = defaultDataDir
	}
	return loadReceipt(dir)
}

func saveReceipt(dir string, r Receipt) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := receiptPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, receiptPath(dir)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func digestsEqual(prev, cur map[string]string) bool {
	if len(prev) == 0 {
		return false
	}
	for _, s := range geoSources {
		if prev[s.name] == "" || !strings.EqualFold(prev[s.name], cur[s.name]) {
			return false
		}
	}
	return true
}

// guardStats — защита от отравления/усечения источника: пустая база или
// аномальный скачок числа диапазонов относительно прошлой успешной сборки.
func guardStats(st buildStats, prev Receipt) error {
	if st.CityRows <= 0 || st.ASNRows <= 0 || st.CountryRows <= 0 {
		return fmt.Errorf("geo: empty build (city=%d asn=%d country=%d)", st.CityRows, st.ASNRows, st.CountryRows)
	}
	if prev.CityRows > 0 {
		ratio := float64(st.CityRows) / float64(prev.CityRows)
		if ratio < 0.5 || ratio > 2.0 {
			return fmt.Errorf("geo: city rows anomaly %.2fx (prev=%d new=%d)", ratio, prev.CityRows, st.CityRows)
		}
	}
	if prev.ASNRows > 0 {
		ratio := float64(st.ASNRows) / float64(prev.ASNRows)
		if ratio < 0.5 || ratio > 2.0 {
			return fmt.Errorf("geo: asn rows anomaly %.2fx (prev=%d new=%d)", ratio, prev.ASNRows, st.ASNRows)
		}
	}
	return nil
}

func acquireUpdateLock(path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("geo: update already running")
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func normalizeCfg(cfg Config) Config {
	if cfg.DataDir == "" {
		cfg.DataDir = defaultDataDir
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultBaseURL
	}
	if cfg.APIURL == "" {
		cfg.APIURL = defaultAPIURL
	}
	return cfg
}

// RunUpdate — полный синхронный цикл обновления в текущем процессе (agl --geo-update).
func RunUpdate(cfg Config) error {
	cfg = normalizeCfg(cfg)
	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		return err
	}
	unlock, err := acquireUpdateLock(cfg.LockPath)
	if err != nil {
		logf(cfg, "geo.update_busy", "WARNING", err.Error())
		return err
	}
	defer unlock()

	logf(cfg, "geo.update_start", "INFO", cfg.BaseURL)
	client := &http.Client{Timeout: 20 * time.Minute}

	digests, err := fetchDigests(client, cfg.APIURL)
	if err != nil {
		logf(cfg, "geo.update_failed", "ERROR", err.Error())
		return err
	}
	crossCheckChecksums(client, cfg, digests)

	prev, _ := loadReceipt(cfg.DataDir)
	binPath := filepath.Join(cfg.DataDir, "geo.bin")
	if _, errStat := os.Stat(binPath); errStat == nil && digestsEqual(prev.Digests, digests) {
		prev.LastCheck = time.Now().UTC()
		_ = saveReceipt(cfg.DataDir, prev)
		logf(cfg, "geo.update_skip", "INFO", "source digests unchanged")
		return nil
	}

	// Сборка в staging: старая база остаётся боевой до полной проверки.
	stagePath := filepath.Join(cfg.DataDir, "geo.bin.stage")
	_ = os.Remove(stagePath)
	fail := func(event string, err error) error {
		os.Remove(stagePath)
		logf(cfg, event, "ERROR", err.Error())
		return err
	}

	sources := make([]*fetchedSource, len(geoSources))
	defer func() {
		for _, s := range sources {
			if s != nil {
				s.close()
			}
		}
	}()

	readers := make([]io.Reader, len(geoSources))
	for i := range geoSources {
		idx, sf := i, geoSources[i]
		readers[i] = &lazySource{open: func() (io.Reader, error) {
			fs, errOpen := openSource(client, cfg.BaseURL, sf.name, sf.gzip, digests[sf.name])
			if errOpen != nil {
				return nil, errOpen
			}
			sources[idx] = fs
			return fs.plain, nil
		}}
	}

	st, err := buildDatabase(stagePath, buildSources{
		CityV4: readers[0], CityV6: readers[1],
		ASNv4: readers[2], ASNv6: readers[3],
	}, defaultBuildLimits())
	if err != nil {
		return fail("geo.update_failed", err)
	}
	for _, fs := range sources {
		if fs == nil {
			continue
		}
		if errVerify := fs.verify(); errVerify != nil {
			return fail("geo.hash_mismatch", errVerify)
		}
	}
	if errGuard := guardStats(st, prev); errGuard != nil {
		return fail("geo.anomaly_reject", errGuard)
	}
	if errRename := os.Rename(stagePath, binPath); errRename != nil {
		return fail("geo.update_failed", errRename)
	}

	now := time.Now().UTC()
	rec := Receipt{
		FormatVersion: formatVersion,
		LastCheck:     now,
		LastSuccess:   now,
		Digests:       digests,
		CityRows:      st.CityRows,
		ASNRows:       st.ASNRows,
		CountryRows:   st.CountryRows,
		PoolStrings:   st.PoolStrings,
		MergedCity:    st.MergedCity,
		MergedASN:     st.MergedASN,
		BrokenCity:    st.BrokenCity,
		BrokenASN:     st.BrokenASN,
		Source:        cfg.BaseURL,
	}
	if fi, errStat := os.Stat(binPath); errStat == nil {
		rec.BinBytes = fi.Size()
	}
	if errSave := saveReceipt(cfg.DataDir, rec); errSave != nil {
		logf(cfg, "geo.receipt_write_fail", "WARNING", errSave.Error())
	}
	logf(cfg, "geo.update_success", "SUCCESS",
		fmt.Sprintf("city=%d asn=%d country=%d pool=%d bytes=%d",
			st.CityRows, st.ASNRows, st.CountryRows, st.PoolStrings, rec.BinBytes))
	return nil
}

// SpawnUpdate — короткий дочерний процесс `agl --geo-update`.
// Тяжёлая сборка изолирована от демонов; результат подхватывается по mtime.
func SpawnUpdate() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "--geo-update")
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// startUpdateWorker — минутный тик вотчера: подхват готовой базы + запуск по расписанию.
func startUpdateWorker(cfg Config) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		var lastSpawnDay string
		for range ticker.C {
			ReloadIfChanged()
			auto, hour := cfg.AutoUpdate, cfg.UpdateHour
			if cfg.Policy != nil {
				auto, hour = cfg.Policy()
			}
			if !auto {
				continue
			}
			now := time.Now()
			day := now.Format("2006-01-02")
			if now.Hour() != hour || day == lastSpawnDay {
				continue
			}
			lastSpawnDay = day
			if err := SpawnUpdate(); err != nil {
				logf(cfg, "geo.worker_spawn_fail", "WARNING", err.Error())
			} else {
				logf(cfg, "geo.worker_spawn", "INFO", fmt.Sprintf("scheduled update at %02d:00", hour))
			}
		}
	}()
}
