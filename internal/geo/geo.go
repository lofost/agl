// internal/geo/geo.go
// Публичный API гео-движка. Чистый stdlib; логирование — инъекцией колбэка.
// LookupCountry — горячий путь тарпита (zero-alloc, полное имя страны как в легаси).
// LookupFull — read-time обогащение панели (disk-backed pread, может аллоцировать).
package geo

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Unknown — заглушка холодного старта / промаха / невалидного IP.
const Unknown = "Unknown"

// GeoInfo — результат обогащения на этапе чтения.
type GeoInfo struct {
	Country    string // полное каноническое имя (как писал geoiplookup)
	CountryISO string // ISO-2 (для флагов/карт, на будущее)
	City       string
	Lat        float32
	Lon        float32
	ASN        uint32
	Org        string
}

// Mode задаёт профиль загрузки базы под процесс.
type Mode int

const (
	ModeCountry Mode = iota // тарпит: country-блок в RAM, zero-alloc LookupCountry
	ModeFull                // вотчер: fd + offsets пула, disk-backed LookupFull
)

// Config — параметры запуска. Поля воркера обновления используются на след. шаге.
type Config struct {
	DataDir    string
	Mode       Mode
	Log        func(event, level, msg string) // caller wire -> sys.LogAction + i18n
	AutoUpdate bool
	UpdateHour int
	LockPath   string             // flock единственности обновления (config.FileGeoUpdateLock)
	Policy     func() (bool, int) // живая политика (auto, hour) из config.C; nil → статические поля
	BaseURL    string             // корень загрузок (для тестов/зеркала)
	APIURL     string             // release API (для тестов)
}

type database struct {
	h       header
	path    string
	mtime   time.Time
	size    int64
	country []byte      // ModeCountry: RAM country-блок
	file    *os.File    // ModeFull: fd для pread
	pool    []poolEntry // ModeFull: таблица смещений строк
}

var (
	current   atomic.Pointer[database]
	startOnce = new(sync.Once)
	cfgMu     sync.Mutex
	activeCfg Config

	// Отложенное освобождение предыдущего снимка: grace-окно вместо суток.
	retireMu    sync.Mutex
	retireOld   *database
	retireTimer *time.Timer
)

// retireGrace — окно на завершение in-flight ReadAt перед закрытием старого fd.
const retireGrace = 10 * time.Second

func logf(cfg Config, event, level, msg string) {
	if cfg.Log != nil {
		cfg.Log(event, level, msg)
	}
}

// Start — одноразовая инициализация процесса. Холодный старт не блокирует:
// если базы нет, Lookup возвращает заглушки, воркеры ловушек живут.
func Start(cfg Config) {
	startOnce.Do(func() {
		if cfg.DataDir == "" {
			cfg.DataDir = defaultDataDir
		}
		cfgMu.Lock()
		activeCfg = cfg
		cfgMu.Unlock()
		_ = os.MkdirAll(cfg.DataDir, 0755)
		path := filepath.Join(cfg.DataDir, "geo.bin")
		db, err := loadDatabase(path, cfg.Mode)
		if err != nil {
			logf(cfg, "geo.base_missing", "INFO", err.Error())
		} else {
			swap(db)
			logf(cfg, "geo.loaded", "SUCCESS", path)
		}
		// Воркер обновления живёт только в вотчере (ModeFull).
		// Стартует и при холодной базе: авто-режим должен уметь её добыть.
		if cfg.Mode == ModeFull {
			startUpdateWorker(cfg)
		}
	})
}

// swap — атомарная горячая замена. fd ушедшего снимка закрываем на следующем
// обновлении (grace в целый цикл): in-flight pread завершаются за микросекунды.
// swap публикует новый снимок; предыдущий освобождается через retireGrace.
// Сутки удержания держали удалённый geo.bin (блоки диска не освобождались)
// и дублировали pool/country в heap. Поля снимка НЕ зануляем: читатель может
// держать указатель. Close конкурентен с ReadAt и вернёт ошибку → заглушка.
func swap(db *database) {
	old := current.Swap(db)

	retireMu.Lock()
	defer retireMu.Unlock()

	if retireTimer != nil {
		retireTimer.Stop()
		retireTimer = nil
	}
	if retireOld != nil {
		closeSnapshot(retireOld)
		retireOld = nil
	}
	if old == nil {
		return
	}
	retireOld = old
	retireTimer = time.AfterFunc(retireGrace, func() {
		retireMu.Lock()
		if retireOld != nil {
			closeSnapshot(retireOld)
			retireOld = nil
		}
		retireTimer = nil
		retireMu.Unlock()
		// Слайсы стали недостижимы — возвращаем страницы ядру.
		debug.FreeOSMemory()
	})
}

// closeSnapshot закрывает fd снимка. Слайсы pool/country соберёт GC,
// когда снимок станет недостижим (retireOld = nil).
func closeSnapshot(db *database) {
	if db.file != nil {
		_ = db.file.Close()
	}
}

// Ready сообщает, загружена ли база.
func Ready() bool { return current.Load() != nil }

// Reload — перечитать базу с диска и горячо заменить (после обновления).
func Reload() error {
	cfgMu.Lock()
	cfg := activeCfg
	cfgMu.Unlock()
	path := filepath.Join(cfg.DataDir, "geo.bin")
	db, err := loadDatabase(path, cfg.Mode)
	if err != nil {
		return err
	}
	swap(db)
	return nil
}

// ReloadIfChanged — stat mtime/size; перечитывает только при изменении файла.
// Вызывается тарпитом из reconcileOnce (15с) — без отдельного тикера.
func ReloadIfChanged() bool {
	cfgMu.Lock()
	cfg := activeCfg
	cfgMu.Unlock()
	path := filepath.Join(cfg.DataDir, "geo.bin")
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if db := current.Load(); db != nil && st.ModTime().Equal(db.mtime) && st.Size() == db.size {
		return false
	}
	if err := Reload(); err != nil {
		return false
	}
	return true
}

// ResetForTest — сброс синглтона. ТОЛЬКО ДЛЯ ТЕСТОВ.
func ResetForTest() {
	if db := current.Swap(nil); db != nil {
		closeSnapshot(db)
	}
	retireMu.Lock()
	if retireTimer != nil {
		retireTimer.Stop()
		retireTimer = nil
	}
	if retireOld != nil {
		closeSnapshot(retireOld)
		retireOld = nil
	}
	retireMu.Unlock()
	startOnce = new(sync.Once)
}

func countryName(iso [2]byte) string {
	if s, ok := countryNames[iso]; ok {
		return s
	}
	if s, ok := countryFallback[iso]; ok {
		return s
	}
	return Unknown
}

// LookupCountry — горячий путь ловушек: полное имя страны или Unknown. Zero-alloc.
func LookupCountry(ipStr string) string {
	db := current.Load()
	if db == nil {
		return Unknown
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return Unknown
	}
	key := addr.Unmap().As16()
	var iso [2]byte
	if db.country != nil {
		if searchRAM(db.country, db.h.countryN, countryRecSize, key, iso[:]) {
			return countryName(iso)
		}
		return Unknown
	}
	if db.file != nil {
		var rec [countryRecSize]byte
		if searchDiskRec(db.file, db.h.countryOff, db.h.countryN, countryRecSize, key, rec[:]) {
			copy(iso[:], rec[32:34])
			return countryName(iso)
		}
	}
	return Unknown
}

// LookupFull — read-time обогащение панели. Disk-backed; строки из пула (alloc допустим).
func LookupFull(ipStr string) GeoInfo {
	info := GeoInfo{Country: Unknown, City: Unknown, Org: Unknown}
	db := current.Load()
	if db == nil {
		return info
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return info
	}
	key := addr.Unmap().As16()
	if db.file != nil {
		var rec [cityRecSize]byte
		if searchDiskRec(db.file, db.h.cityOff, db.h.cityN, cityRecSize, key, rec[:]) {
			var iso [2]byte
			copy(iso[:], rec[32:34])
			info.CountryISO = string(iso[:])
			info.Country = countryName(iso)
			info.Lat = math.Float32frombits(binary.LittleEndian.Uint32(rec[38:42]))
			info.Lon = math.Float32frombits(binary.LittleEndian.Uint32(rec[42:46]))
			info.City = db.poolString(binary.LittleEndian.Uint32(rec[34:38]))
		}
		var arec [asnRecSize]byte
		if searchDiskRec(db.file, db.h.asnOff, db.h.asnN, asnRecSize, key, arec[:]) {
			info.ASN = binary.LittleEndian.Uint32(arec[32:36])
			info.Org = db.poolString(binary.LittleEndian.Uint32(arec[36:40]))
		}
	} else if db.country != nil {
		var iso [2]byte
		if searchRAM(db.country, db.h.countryN, countryRecSize, key, iso[:]) {
			info.CountryISO = string(iso[:])
			info.Country = countryName(iso)
		}
	}
	return info
}

func (db *database) poolString(idx uint32) string {
	if db.file == nil || int(idx) >= len(db.pool) {
		return Unknown
	}
	e := db.pool[idx]
	if e.length == 0 {
		return Unknown
	}
	buf := make([]byte, e.length)
	if _, err := db.file.ReadAt(buf, db.h.poolOff+int64(e.off)); err != nil {
		return Unknown
	}
	return string(buf)
}

// searchRAM: бинарный поиск по RAM-блоку, последний start<=key, проверка end>=key.
func searchRAM(block []byte, n, recSize int, key [16]byte, isoOut []byte) bool {
	i := sort.Search(n, func(i int) bool {
		off := i * recSize
		return bytes.Compare(block[off:off+16], key[:]) > 0
	}) - 1
	if i < 0 {
		return false
	}
	off := i * recSize
	if bytes.Compare(key[:], block[off+16:off+32]) <= 0 {
		copy(isoOut, block[off+32:off+34])
		return true
	}
	return false
}

// searchDiskRec: бинарный поиск pread-ом по файлу; финальную запись читает в out.
func searchDiskRec(f *os.File, base int64, n, recSize int, key [16]byte, out []byte) bool {
	var sb [16]byte
	i := sort.Search(n, func(i int) bool {
		off := base + int64(i)*int64(recSize)
		if _, err := f.ReadAt(sb[:], off); err != nil {
			return true
		}
		return bytes.Compare(sb[:], key[:]) > 0
	}) - 1
	if i < 0 {
		return false
	}
	off := base + int64(i)*int64(recSize)
	if _, err := f.ReadAt(out, off); err != nil {
		return false
	}
	return bytes.Compare(key[:], out[16:32]) <= 0
}
