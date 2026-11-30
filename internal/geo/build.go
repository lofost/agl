// internal/geo/build.go
// Потоковая сборка geo.bin из CSV-источников. Сырые CSV на диск не пишутся.
// Склейка соседних одинаковых диапазонов на лету; пул строк — в хвост файла.
// Пик RAM: intern-мапа + пул + country-диапазоны (~60-90 МБ), изолируется в oneshot-процессе.
package geo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// buildStats — счётчики для квитанции и anomaly-guard.
type buildStats struct {
	CityRows, ASNRows, CountryRows, PoolStrings int
	BrokenCity, BrokenASN                       int
	MergedCity, MergedASN                       int
}

// buildLimits — предохранители парсера недоверенных данных.
type buildLimits struct {
	MaxRowsPerFile int
	MaxStringLen   int
	MaxBrokenPct   float64 // процент битых строк, выше которого файл отвергается
}

func defaultBuildLimits() buildLimits {
	return buildLimits{MaxRowsPerFile: 20000000, MaxStringLen: 256, MaxBrokenPct: 1.0}
}

// buildSources — потоки CSV (распаковка и hash-обёртки — на стороне update.go).
type buildSources struct {
	CityV4, CityV6 io.Reader // 10 колонок
	ASNv4, ASNv6   io.Reader // 4 колонки
}

// streamSaver пишет блоки последовательно: city -> asn -> country -> pool(хвост).
type streamSaver struct {
	path, tmp                    string
	f                            *os.File
	bw                           *bufio.Writer
	cw, aw, kw, pw               io.Writer
	hCity, hASN, hCountry, hPool hash.Hash32
	cityN, asnN, countryN        int
	poolBytes                    uint32
}

func newStreamSaver(path string) (*streamSaver, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".geo-build-*")
	if err != nil {
		return nil, err
	}
	s := &streamSaver{path: path, tmp: f.Name(), f: f}
	s.bw = bufio.NewWriterSize(f, 1<<20)
	if _, err := s.bw.Write(make([]byte, headerSize)); err != nil {
		f.Close()
		os.Remove(s.tmp)
		return nil, err
	}
	s.hCity, s.hASN, s.hCountry, s.hPool = crc32.NewIEEE(), crc32.NewIEEE(), crc32.NewIEEE(), crc32.NewIEEE()
	s.cw = io.MultiWriter(s.bw, s.hCity)
	s.aw = io.MultiWriter(s.bw, s.hASN)
	s.kw = io.MultiWriter(s.bw, s.hCountry)
	s.pw = io.MultiWriter(s.bw, s.hPool)
	return s, nil
}

func (s *streamSaver) writeCity(r *cityRow) error {
	var b [cityRecSize]byte
	encodeCity(b[:], r)
	_, err := s.cw.Write(b[:])
	s.cityN++
	return err
}

func (s *streamSaver) writeASN(r *asnRow) error {
	var b [asnRecSize]byte
	encodeASN(b[:], r)
	_, err := s.aw.Write(b[:])
	s.asnN++
	return err
}

func (s *streamSaver) writeCountry(r *countryRow) error {
	var b [countryRecSize]byte
	encodeCountry(b[:], r)
	_, err := s.kw.Write(b[:])
	s.countryN++
	return err
}

func (s *streamSaver) abort() {
	s.f.Close()
	os.Remove(s.tmp)
}

func (s *streamSaver) finish(pool []string) error {
	var lb [2]byte
	for _, str := range pool {
		if len(str) > 0xFFFF {
			return fmt.Errorf("geo: pool string too long: %d", len(str))
		}
		binary.LittleEndian.PutUint16(lb[:], uint16(len(str)))
		if _, err := s.pw.Write(lb[:]); err != nil {
			return err
		}
		if _, err := io.WriteString(s.pw, str); err != nil {
			return err
		}
		s.poolBytes += uint32(2 + len(str))
	}
	if err := s.bw.Flush(); err != nil {
		return err
	}
	var hdr [headerSize]byte
	copy(hdr[0:4], magic)
	binary.LittleEndian.PutUint32(hdr[4:8], formatVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(s.cityN))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(s.asnN))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(s.countryN))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(pool)))
	binary.LittleEndian.PutUint32(hdr[24:28], s.poolBytes)
	binary.LittleEndian.PutUint32(hdr[28:32], s.hCity.Sum32())
	binary.LittleEndian.PutUint32(hdr[32:36], s.hASN.Sum32())
	binary.LittleEndian.PutUint32(hdr[36:40], s.hCountry.Sum32())
	binary.LittleEndian.PutUint32(hdr[40:44], s.hPool.Sum32())
	if _, err := s.f.WriteAt(hdr[:], 0); err != nil {
		return err
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	if err := s.f.Close(); err != nil {
		return err
	}
	return os.Rename(s.tmp, s.path)
}

type builder struct {
	s            *streamSaver
	lim          buildLimits
	pool         []string
	intern       map[string]uint32
	prevCity     cityRow
	haveCity     bool
	prevASN      asnRow
	haveASN      bool
	prevCountry  countryRow
	haveCountry  bool
	countryBuf   []countryRow
	lastStart    [16]byte
	haveLast     bool
	lastASNStart [16]byte
	haveLastASN  bool
	st           buildStats
}

// buildDatabase потоково собирает geo.bin из CSV (tmp -> fsync -> rename).
func buildDatabase(path string, src buildSources, lim buildLimits) (buildStats, error) {
	s, err := newStreamSaver(path)
	if err != nil {
		return buildStats{}, err
	}
	b := &builder{s: s, lim: lim, pool: []string{""}, intern: make(map[string]uint32)}
	ok := false
	defer func() {
		if !ok {
			s.abort()
		}
	}()

	for _, r := range []io.Reader{src.CityV4, src.CityV6} {
		if r == nil {
			continue
		}
		if err := b.feedCity(r); err != nil {
			return b.st, err
		}
	}
	if b.haveCity {
		if err := s.writeCity(&b.prevCity); err != nil {
			return b.st, err
		}
		b.haveCity = false
	}
	if b.haveCountry {
		b.flushCountry()
	}
	for _, r := range []io.Reader{src.ASNv4, src.ASNv6} {
		if r == nil {
			continue
		}
		if err := b.feedASN(r); err != nil {
			return b.st, err
		}
	}
	if b.haveASN {
		if err := s.writeASN(&b.prevASN); err != nil {
			return b.st, err
		}
		b.haveASN = false
	}
	for i := range b.countryBuf {
		if err := s.writeCountry(&b.countryBuf[i]); err != nil {
			return b.st, err
		}
	}
	if err := s.finish(b.pool); err != nil {
		return b.st, err
	}
	ok = true
	b.st.CityRows, b.st.ASNRows, b.st.CountryRows = s.cityN, s.asnN, s.countryN
	b.st.PoolStrings = len(b.pool)
	return b.st, nil
}

func (b *builder) flushCountry() {
	b.countryBuf = append(b.countryBuf, b.prevCountry)
	b.haveCountry = false
}

func (b *builder) internString(s string) uint32 {
	if s == "" {
		return 0
	}
	if idx, ok := b.intern[s]; ok {
		return idx
	}
	idx := uint32(len(b.pool))
	b.pool = append(b.pool, s)
	b.intern[s] = idx
	return idx
}

func (b *builder) feedCity(r io.Reader) error {
	cr := csv.NewReader(bufio.NewReaderSize(r, 1<<16))
	cr.FieldsPerRecord = 10
	cr.ReuseRecord = true
	rows, broken := 0, 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("geo: city csv: %w", err)
		}
		rows++
		if rows > b.lim.MaxRowsPerFile {
			return fmt.Errorf("geo: city row limit exceeded")
		}
		start, e1 := netip.ParseAddr(rec[0])
		end, e2 := netip.ParseAddr(rec[1])
		iso := rec[2]
		if e1 != nil || e2 != nil || !upperAlpha(iso) {
			broken++
			continue
		}
		sk, ek := start.Unmap().As16(), end.Unmap().As16()
		if bytes.Compare(sk[:], ek[:]) > 0 {
			broken++
			continue
		}
		if b.haveLast && bytes.Compare(b.lastStart[:], sk[:]) > 0 {
			return fmt.Errorf("geo: city input not sorted")
		}
		b.lastStart, b.haveLast = sk, true

		city := sanitizeName(rec[5], b.lim.MaxStringLen)
		lat, lon := parseCoord(rec[7], 90), parseCoord(rec[8], 180)
		row := cityRow{start: sk, end: ek, country: [2]byte{iso[0], iso[1]}, cityIdx: b.internString(city), lat: lat, lon: lon}
		if b.haveCity && b.prevCity.country == row.country && b.prevCity.cityIdx == row.cityIdx &&
			b.prevCity.lat == row.lat && b.prevCity.lon == row.lon && contiguous16(b.prevCity.end, sk) {
			b.prevCity.end = ek
			b.st.MergedCity++
		} else {
			if b.haveCity {
				if err := b.s.writeCity(&b.prevCity); err != nil {
					return err
				}
			}
			b.prevCity, b.haveCity = row, true
		}
		ciso := [2]byte{iso[0], iso[1]}
		if b.haveCountry && b.prevCountry.country == ciso && contiguous16(b.prevCountry.end, sk) {
			b.prevCountry.end = ek
		} else {
			if b.haveCountry {
				b.flushCountry()
			}
			b.prevCountry, b.haveCountry = countryRow{start: sk, end: ek, country: ciso}, true
		}
	}
	b.st.BrokenCity += broken
	if rows > 0 && float64(broken)*100/float64(rows) > b.lim.MaxBrokenPct {
		return fmt.Errorf("geo: city broken rows %.2f%% > limit", float64(broken)*100/float64(rows))
	}
	return nil
}

func (b *builder) feedASN(r io.Reader) error {
	cr := csv.NewReader(bufio.NewReaderSize(r, 1<<16))
	cr.FieldsPerRecord = 4
	cr.ReuseRecord = true
	rows, broken := 0, 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("geo: asn csv: %w", err)
		}
		rows++
		if rows > b.lim.MaxRowsPerFile {
			return fmt.Errorf("geo: asn row limit exceeded")
		}
		start, e1 := netip.ParseAddr(rec[0])
		end, e2 := netip.ParseAddr(rec[1])
		asn, e3 := strconv.ParseUint(strings.TrimPrefix(rec[2], "AS"), 10, 32)
		if e1 != nil || e2 != nil || e3 != nil {
			broken++
			continue
		}
		sk, ek := start.Unmap().As16(), end.Unmap().As16()
		if bytes.Compare(sk[:], ek[:]) > 0 {
			broken++
			continue
		}
		if b.haveLastASN && bytes.Compare(b.lastASNStart[:], sk[:]) > 0 {
			return fmt.Errorf("geo: asn input not sorted")
		}
		b.lastASNStart, b.haveLastASN = sk, true

		org := sanitizeName(rec[3], b.lim.MaxStringLen)
		row := asnRow{start: sk, end: ek, asn: uint32(asn), orgIdx: b.internString(org)}
		if b.haveASN && b.prevASN.asn == row.asn && b.prevASN.orgIdx == row.orgIdx && contiguous16(b.prevASN.end, sk) {
			b.prevASN.end = ek
			b.st.MergedASN++
		} else {
			if b.haveASN {
				if err := b.s.writeASN(&b.prevASN); err != nil {
					return err
				}
			}
			b.prevASN, b.haveASN = row, true
		}
	}
	b.st.BrokenASN += broken
	if rows > 0 && float64(broken)*100/float64(rows) > b.lim.MaxBrokenPct {
		return fmt.Errorf("geo: asn broken rows %.2f%% > limit", float64(broken)*100/float64(rows))
	}
	return nil
}

func upperAlpha(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func parseCoord(s string, lim float64) float32 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 32)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v > lim || v < -lim {
		return 0
	}
	return float32(v)
}

// sanitizeName: валидный UTF-8, без управляющих символов, с потолком длины.
func sanitizeName(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ToValidUTF8(s, "")
	var sb strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			sb.WriteRune(r)
		}
	}
	s = sb.String()
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return s
}

// contiguous16: curStart == prevEnd + 1 (big-endian инкремент).
func contiguous16(prevEnd, curStart [16]byte) bool {
	var next [16]byte
	copy(next[:], prevEnd[:])
	for i := 15; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			break
		}
	}
	return next == curStart
}
