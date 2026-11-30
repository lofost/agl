// internal/geo/format.go
// Бинарный формат TGEO v1: плоские отсортированные блоки + пул строк в хвосте.
// Поблочные CRC32: тарпит грузит только country-блок, вотчер читает city/asn
// через pread (os.File.ReadAt), не держа диапазоны в heap.
package geo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
)

const (
	magic          = "TGEO"
	formatVersion  = 1
	headerSize     = 64
	cityRecSize    = 46 // start16 end16 ISO2 cityIdx4 lat4 lon4
	asnRecSize     = 40 // start16 end16 asn4 orgIdx4
	countryRecSize = 34 // start16 end16 ISO2
)

type cityRow struct {
	start, end [16]byte
	country    [2]byte
	cityIdx    uint32
	lat, lon   float32
}

type asnRow struct {
	start, end [16]byte
	asn        uint32
	orgIdx     uint32
}

type countryRow struct {
	start, end [16]byte
	country    [2]byte
}

type poolEntry struct {
	off    uint32 // смещение строки внутри pool-блока (после u16 длины)
	length uint16
}

type header struct {
	cityN, asnN, countryN, strN int
	poolBytes                   int
	cityOff, asnOff             int64
	countryOff, poolOff         int64
	crcCity, crcASN             uint32
	crcCountry, crcPool         uint32
}

// saveDatabase потоково пишет geo.bin: tmp -> fsync -> rename (POSIX-подмена).
// Требования: блоки отсортированы по start, start<=end, pool[0]=="".
func saveDatabase(path string, cities []cityRow, asns []asnRow, countries []countryRow, pool []string) (err error) {
	if err = validateOrder(cities, asns, countries); err != nil {
		return err
	}
	if len(pool) == 0 || pool[0] != "" {
		return fmt.Errorf("geo: pool[0] must be empty string")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".geo-bin-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()

	bw := bufio.NewWriterSize(f, 1<<20)
	if _, err = bw.Write(make([]byte, headerSize)); err != nil { // резерв заголовка
		return err
	}

	hCity := crc32.NewIEEE()
	cw := io.MultiWriter(bw, hCity)
	var rec [cityRecSize]byte
	for i := range cities {
		encodeCity(rec[:], &cities[i])
		if _, err = cw.Write(rec[:]); err != nil {
			return err
		}
	}

	hASN := crc32.NewIEEE()
	aw := io.MultiWriter(bw, hASN)
	var arec [asnRecSize]byte
	for i := range asns {
		encodeASN(arec[:], &asns[i])
		if _, err = aw.Write(arec[:]); err != nil {
			return err
		}
	}

	hCountry := crc32.NewIEEE()
	kw := io.MultiWriter(bw, hCountry)
	var krec [countryRecSize]byte
	for i := range countries {
		encodeCountry(krec[:], &countries[i])
		if _, err = kw.Write(krec[:]); err != nil {
			return err
		}
	}

	hPool := crc32.NewIEEE()
	pw := io.MultiWriter(bw, hPool)
	var lb [2]byte
	var poolBytes uint32
	for _, s := range pool {
		if len(s) > 0xFFFF {
			return fmt.Errorf("geo: pool string too long: %d", len(s))
		}
		binary.LittleEndian.PutUint16(lb[:], uint16(len(s)))
		if _, err = pw.Write(lb[:]); err != nil {
			return err
		}
		if _, err = io.WriteString(pw, s); err != nil {
			return err
		}
		poolBytes += uint32(2 + len(s))
	}
	if err = bw.Flush(); err != nil {
		return err
	}

	var hdr [headerSize]byte
	copy(hdr[0:4], magic)
	binary.LittleEndian.PutUint32(hdr[4:8], formatVersion)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(cities)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(asns)))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(countries)))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(pool)))
	binary.LittleEndian.PutUint32(hdr[24:28], poolBytes)
	binary.LittleEndian.PutUint32(hdr[28:32], hCity.Sum32())
	binary.LittleEndian.PutUint32(hdr[32:36], hASN.Sum32())
	binary.LittleEndian.PutUint32(hdr[36:40], hCountry.Sum32())
	binary.LittleEndian.PutUint32(hdr[40:44], hPool.Sum32())
	if _, err = f.WriteAt(hdr[:], 0); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func validateOrder(cities []cityRow, asns []asnRow, countries []countryRow) error {
	for i := range cities {
		if bytes.Compare(cities[i].start[:], cities[i].end[:]) > 0 {
			return fmt.Errorf("geo: city %d start>end", i)
		}
		if i > 0 && bytes.Compare(cities[i-1].start[:], cities[i].start[:]) > 0 {
			return fmt.Errorf("geo: city not sorted at %d", i)
		}
	}
	for i := range asns {
		if bytes.Compare(asns[i].start[:], asns[i].end[:]) > 0 {
			return fmt.Errorf("geo: asn %d start>end", i)
		}
		if i > 0 && bytes.Compare(asns[i-1].start[:], asns[i].start[:]) > 0 {
			return fmt.Errorf("geo: asn not sorted at %d", i)
		}
	}
	for i := range countries {
		if bytes.Compare(countries[i].start[:], countries[i].end[:]) > 0 {
			return fmt.Errorf("geo: country %d start>end", i)
		}
		if i > 0 && bytes.Compare(countries[i-1].start[:], countries[i].start[:]) > 0 {
			return fmt.Errorf("geo: country not sorted at %d", i)
		}
	}
	return nil
}

func encodeCity(b []byte, r *cityRow) {
	copy(b[0:16], r.start[:])
	copy(b[16:32], r.end[:])
	copy(b[32:34], r.country[:])
	binary.LittleEndian.PutUint32(b[34:38], r.cityIdx)
	binary.LittleEndian.PutUint32(b[38:42], math.Float32bits(r.lat))
	binary.LittleEndian.PutUint32(b[42:46], math.Float32bits(r.lon))
}

func encodeASN(b []byte, r *asnRow) {
	copy(b[0:16], r.start[:])
	copy(b[16:32], r.end[:])
	binary.LittleEndian.PutUint32(b[32:36], r.asn)
	binary.LittleEndian.PutUint32(b[36:40], r.orgIdx)
}

func encodeCountry(b []byte, r *countryRow) {
	copy(b[0:16], r.start[:])
	copy(b[16:32], r.end[:])
	copy(b[32:34], r.country[:])
}

func parseHeader(b []byte) (header, error) {
	var h header
	if len(b) < headerSize || string(b[0:4]) != magic {
		return h, fmt.Errorf("geo: bad magic")
	}
	if v := binary.LittleEndian.Uint32(b[4:8]); v != formatVersion {
		return h, fmt.Errorf("geo: unsupported version %d", v)
	}
	h.cityN = int(binary.LittleEndian.Uint32(b[8:12]))
	h.asnN = int(binary.LittleEndian.Uint32(b[12:16]))
	h.countryN = int(binary.LittleEndian.Uint32(b[16:20]))
	h.strN = int(binary.LittleEndian.Uint32(b[20:24]))
	h.poolBytes = int(binary.LittleEndian.Uint32(b[24:28]))
	h.crcCity = binary.LittleEndian.Uint32(b[28:32])
	h.crcASN = binary.LittleEndian.Uint32(b[32:36])
	h.crcCountry = binary.LittleEndian.Uint32(b[36:40])
	h.crcPool = binary.LittleEndian.Uint32(b[40:44])
	h.cityOff = headerSize
	h.asnOff = h.cityOff + int64(h.cityN)*cityRecSize
	h.countryOff = h.asnOff + int64(h.asnN)*asnRecSize
	h.poolOff = h.countryOff + int64(h.countryN)*countryRecSize
	return h, nil
}

// loadDatabase: ModeCountry — только country-блок в RAM (тарпит);
// ModeFull — fd + таблица смещений пула, диапазоны читаются pread-ом (вотчер).
func loadDatabase(path string, mode Mode) (*database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var hb [headerSize]byte
	if _, err := f.ReadAt(hb[:], 0); err != nil {
		f.Close()
		return nil, err
	}
	h, err := parseHeader(hb[:])
	if err != nil {
		f.Close()
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Size() < h.poolOff+int64(h.poolBytes) {
		f.Close()
		return nil, fmt.Errorf("geo: truncated file")
	}
	db := &database{h: h, path: path, mtime: st.ModTime(), size: st.Size()}

	if mode == ModeCountry {
		block := make([]byte, int64(h.countryN)*countryRecSize)
		if _, err := f.ReadAt(block, h.countryOff); err != nil {
			f.Close()
			return nil, err
		}
		if crc32.ChecksumIEEE(block) != h.crcCountry {
			f.Close()
			return nil, fmt.Errorf("geo: country crc mismatch")
		}
		db.country = block
		f.Close()
		return db, nil
	}

	// ModeFull: fail-closed — сверяем CRC всех блоков, затем строим offsets пула.
	if err := verifyCRC(f, h.cityOff, int64(h.cityN)*cityRecSize, h.crcCity); err != nil {
		f.Close()
		return nil, err
	}
	if err := verifyCRC(f, h.asnOff, int64(h.asnN)*asnRecSize, h.crcASN); err != nil {
		f.Close()
		return nil, err
	}
	if err := verifyCRC(f, h.countryOff, int64(h.countryN)*countryRecSize, h.crcCountry); err != nil {
		f.Close()
		return nil, err
	}
	if err := verifyCRC(f, h.poolOff, int64(h.poolBytes), h.crcPool); err != nil {
		f.Close()
		return nil, err
	}
	pool, err := buildPoolOffsets(f, h.poolOff, int64(h.poolBytes), h.strN)
	if err != nil {
		f.Close()
		return nil, err
	}
	db.file = f
	db.pool = pool
	return db, nil
}

func verifyCRC(f *os.File, off, n int64, want uint32) error {
	h := crc32.NewIEEE()
	buf := make([]byte, 1<<20)
	remaining := n
	for remaining > 0 {
		chunk := min(int64(len(buf)), remaining)
		if _, err := f.ReadAt(buf[:chunk], off+n-remaining); err != nil {
			return err
		}
		h.Write(buf[:chunk])
		remaining -= chunk
	}
	if h.Sum32() != want {
		return fmt.Errorf("geo: crc mismatch at offset %d", off)
	}
	return nil
}

func buildPoolOffsets(f *os.File, poolOff, poolBytes int64, strN int) ([]poolEntry, error) {
	sr := io.NewSectionReader(f, poolOff, poolBytes)
	br := bufio.NewReaderSize(sr, 1<<16)
	pool := make([]poolEntry, 0, strN)
	var off uint32
	var lb [2]byte
	for i := 0; i < strN; i++ {
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			return nil, err
		}
		l := binary.LittleEndian.Uint16(lb[:])
		pool = append(pool, poolEntry{off: off + 2, length: l})
		if _, err := io.CopyN(io.Discard, br, int64(l)); err != nil {
			return nil, err
		}
		off += 2 + uint32(l)
	}
	return pool, nil
}
