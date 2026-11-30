// internal/geo/geo_test.go
package geo

import (
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func ip16(s string) [16]byte { return netip.MustParseAddr(s).Unmap().As16() }

func buildTestDB(tb testing.TB, city string) string {
	tb.Helper()
	pool := []string{"", city, "Paris", "Example ISP", "Scaleway S.a.s."}
	cities := []cityRow{
		{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), country: [2]byte{'B', 'G'}, cityIdx: 1, lat: 42.6975, lon: 23.3242},
		{start: ip16("94.231.206.0"), end: ip16("94.231.206.255"), country: [2]byte{'F', 'R'}, cityIdx: 2, lat: 48.8566, lon: 2.3522},
		{start: ip16("2001:db8::"), end: ip16("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), country: [2]byte{'F', 'R'}, cityIdx: 2},
	}
	asns := []asnRow{
		{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), asn: 64500, orgIdx: 3},
		{start: ip16("94.231.206.0"), end: ip16("94.231.206.255"), asn: 12876, orgIdx: 4},
	}
	countries := []countryRow{
		{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), country: [2]byte{'B', 'G'}},
		{start: ip16("94.231.206.0"), end: ip16("94.231.206.255"), country: [2]byte{'F', 'R'}},
		{start: ip16("2001:db8::"), end: ip16("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), country: [2]byte{'F', 'R'}},
	}
	path := filepath.Join(tb.TempDir(), "geo.bin")
	if err := saveDatabase(path, cities, asns, countries, pool); err != nil {
		tb.Fatal(err)
	}
	return path
}

func loadMode(tb testing.TB, path string, mode Mode) {
	tb.Helper()
	db, err := loadDatabase(path, mode)
	if err != nil {
		tb.Fatal(err)
	}
	swap(db)
	tb.Cleanup(ResetForTest)
}

func TestModeCountryLookup(t *testing.T) {
	loadMode(t, buildTestDB(t, "Sofia"), ModeCountry)
	cases := []struct{ ip, want string }{
		{"1.0.0.0", "Bulgaria"}, {"1.0.0.255", "Bulgaria"},
		{"::ffff:1.0.0.7", "Bulgaria"},
		{"94.231.206.131", "France"},
		{"2001:db8::1", "France"},
		{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "France"},
		{"1.0.1.0", Unknown}, {"8.8.8.8", Unknown}, {"0.0.0.1", Unknown},
		{"2001:db9::", Unknown}, {"not-an-ip", Unknown}, {"", Unknown},
	}
	for _, c := range cases {
		if got := LookupCountry(c.ip); got != c.want {
			t.Errorf("LookupCountry(%q)=%q want %q", c.ip, got, c.want)
		}
	}
}

func TestModeFullLookup(t *testing.T) {
	loadMode(t, buildTestDB(t, "Sofia"), ModeFull)
	got := LookupFull("94.231.206.131")
	want := GeoInfo{Country: "France", CountryISO: "FR", City: "Paris", Lat: 48.8566, Lon: 2.3522, ASN: 12876, Org: "Scaleway S.a.s."}
	if got != want {
		t.Fatalf("LookupFull got %+v want %+v", got, want)
	}
	got = LookupFull("1.0.0.42")
	if got.Country != "Bulgaria" || got.City != "Sofia" || got.ASN != 64500 || got.Org != "Example ISP" {
		t.Fatalf("v4 got %+v", got)
	}
	if miss := LookupFull("8.8.8.8"); miss != (GeoInfo{Country: Unknown, City: Unknown, Org: Unknown}) {
		t.Fatalf("miss got %+v", miss)
	}
	// LookupCountry в ModeFull тоже работает (disk country-блок)
	if LookupCountry("1.0.0.42") != "Bulgaria" {
		t.Fatal("ModeFull LookupCountry disk path")
	}
}

func TestColdStart(t *testing.T) {
	ResetForTest()
	if Ready() {
		t.Fatal("Ready must be false")
	}
	if LookupCountry("1.0.0.1") != Unknown {
		t.Fatal("cold LookupCountry")
	}
	if LookupFull("1.0.0.1").Country != Unknown {
		t.Fatal("cold LookupFull")
	}
}

var (
	sinkCountry string
	sinkInfo    GeoInfo
)

func TestZeroAllocCountry(t *testing.T) {
	loadMode(t, buildTestDB(t, "Sofia"), ModeCountry)
	if n := testing.AllocsPerRun(1000, func() { sinkCountry = LookupCountry("94.231.206.131") }); n != 0 {
		t.Fatalf("LookupCountry allocs=%v want 0", n)
	}
}

func TestHotSwapConcurrent(t *testing.T) {
	p1 := buildTestDB(t, "Sofia")
	p2 := buildTestDB(t, "Sofia-2")
	db1, err := loadDatabase(p1, ModeCountry)
	if err != nil {
		t.Fatal(err)
	}
	swap(db1)
	t.Cleanup(ResetForTest)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if LookupCountry("1.0.0.42") != "Bulgaria" {
					t.Error("country lost during swap")
					return
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		p := p1
		if i%2 == 1 {
			p = p2
		}
		db, err := loadDatabase(p, ModeCountry)
		if err != nil {
			t.Fatal(err)
		}
		swap(db)
	}
	wg.Wait()
}

func TestCorruptCRC(t *testing.T) {
	good, err := os.ReadFile(buildTestDB(t, "Sofia"))
	if err != nil {
		t.Fatal(err)
	}
	// порча country-блока -> ModeCountry и ModeFull обязаны отвергнуть (fail-closed)
	bad := append([]byte(nil), good...)
	h, _ := parseHeader(good)
	bad[h.countryOff] ^= 0xFF
	corrupt := filepath.Join(t.TempDir(), "geo.bin")
	if err := os.WriteFile(corrupt, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDatabase(corrupt, ModeCountry); err == nil {
		t.Fatal("country crc corruption not detected")
	}
	if _, err := loadDatabase(corrupt, ModeFull); err == nil {
		t.Fatal("full crc corruption not detected")
	}
	trunc := filepath.Join(t.TempDir(), "geo.bin")
	if err := os.WriteFile(trunc, good[:10], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDatabase(trunc, ModeFull); err == nil {
		t.Fatal("truncation not detected")
	}
}

func TestReloadIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geo.bin")
	pool := []string{"", "Sofia", "Paris", "Example ISP", "Scaleway S.a.s."}
	cities := []cityRow{{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), country: [2]byte{'B', 'G'}, cityIdx: 1}}
	asns := []asnRow{{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), asn: 64500, orgIdx: 3}}
	countries := []countryRow{{start: ip16("1.0.0.0"), end: ip16("1.0.0.255"), country: [2]byte{'B', 'G'}}}
	if err := saveDatabase(path, cities, asns, countries, pool); err != nil {
		t.Fatal(err)
	}
	cfgMu.Lock()
	activeCfg = Config{DataDir: dir, Mode: ModeFull}
	cfgMu.Unlock()
	if err := Reload(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ResetForTest)
	if LookupFull("1.0.0.42").City != "Sofia" {
		t.Fatal("initial city")
	}
	if ReloadIfChanged() {
		t.Fatal("no change expected")
	}
	// меняем город и перезаписываем файл
	pool2 := []string{"", "Sofia-NEW", "Paris", "Example ISP", "Scaleway S.a.s."}
	if err := saveDatabase(path, cities, asns, countries, pool2); err != nil {
		t.Fatal(err)
	}
	if !ReloadIfChanged() {
		t.Fatal("change expected")
	}
	if LookupFull("1.0.0.42").City != "Sofia-NEW" {
		t.Fatal("reloaded city not applied")
	}
}

func BenchmarkLookupCountry(b *testing.B) {
	db, err := loadDatabase(buildTestDB(b, "Sofia"), ModeCountry)
	if err != nil {
		b.Fatal(err)
	}
	swap(db)
	b.Cleanup(ResetForTest)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sinkCountry = LookupCountry("94.231.206.131")
	}
}

func BenchmarkLookupFull(b *testing.B) {
	db, err := loadDatabase(buildTestDB(b, "Sofia"), ModeFull)
	if err != nil {
		b.Fatal(err)
	}
	swap(db)
	b.Cleanup(ResetForTest)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sinkInfo = LookupFull("94.231.206.131")
	}
}
