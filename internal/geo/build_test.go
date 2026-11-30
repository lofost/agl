// internal/geo/build_test.go
package geo

import (
	"path/filepath"
	"strings"
	"testing"
)

const cityCSVv4 = "1.0.0.0,1.0.0.127,BG,,,Sofia,,42.7,23.3,\n" +
	"1.0.0.128,1.0.0.255,BG,,,Sofia,,42.7,23.3,\n" +
	"94.231.206.0,94.231.206.255,FR,,,Paris,,48.85,2.35,\n"
const cityCSVv6 = "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,FR,,,Paris,,48.85,2.35,\n"
const asnCSVv4 = "1.0.0.0,1.0.0.255,64500,Example ISP\n94.231.206.0,94.231.206.255,12876,Scaleway S.a.s.\n"
const asnCSVv6 = "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,12876,Scaleway S.a.s.\n"

func buildFromCSV(tb testing.TB) (string, buildStats) {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "geo.bin")
	st, err := buildDatabase(path, buildSources{
		CityV4: strings.NewReader(cityCSVv4), CityV6: strings.NewReader(cityCSVv6),
		ASNv4: strings.NewReader(asnCSVv4), ASNv6: strings.NewReader(asnCSVv6),
	}, defaultBuildLimits())
	if err != nil {
		tb.Fatal(err)
	}
	return path, st
}

func TestBuildAndLookup(t *testing.T) {
	path, st := buildFromCSV(t)
	if st.MergedCity != 1 {
		t.Errorf("MergedCity=%d want 1", st.MergedCity)
	}
	if st.CityRows != 3 {
		t.Errorf("CityRows=%d want 3", st.CityRows)
	}
	db, err := loadDatabase(path, ModeFull)
	if err != nil {
		t.Fatal(err)
	}
	swap(db)
	t.Cleanup(ResetForTest)
	got := LookupFull("1.0.0.42")
	if got.Country != "Bulgaria" || got.City != "Sofia" || got.ASN != 64500 || got.Org != "Example ISP" {
		t.Fatalf("v4 got %+v", got)
	}
	if got.Lat != float32(42.7) {
		t.Errorf("lat=%v want 42.7", got.Lat)
	}
	got = LookupFull("94.231.206.131")
	if got.City != "Paris" || got.ASN != 12876 {
		t.Fatalf("fr got %+v", got)
	}
}

func TestBuildCountryMode(t *testing.T) {
	path, _ := buildFromCSV(t)
	db, err := loadDatabase(path, ModeCountry)
	if err != nil {
		t.Fatal(err)
	}
	swap(db)
	t.Cleanup(ResetForTest)
	if LookupCountry("1.0.0.42") != "Bulgaria" {
		t.Fatal("country v4")
	}
	if LookupCountry("2001:db8::1") != "France" {
		t.Fatal("country v6")
	}
}

func TestBuildRejectsUnsorted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.bin")
	bad := "9.0.0.0,9.0.0.255,BG,,,X,,0,0,\n1.0.0.0,1.0.0.255,BG,,,X,,0,0,\n"
	if _, err := buildDatabase(path, buildSources{CityV4: strings.NewReader(bad)}, defaultBuildLimits()); err == nil {
		t.Fatal("unsorted city must be rejected")
	}
}

func TestBuildSanitize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.bin")
	csv := "1.0.0.0,1.0.0.255,BG,,,So\x01fia,,0,0,\n"
	if _, err := buildDatabase(path, buildSources{CityV4: strings.NewReader(csv)}, defaultBuildLimits()); err != nil {
		t.Fatal(err)
	}
	db, err := loadDatabase(path, ModeFull)
	if err != nil {
		t.Fatal(err)
	}
	swap(db)
	t.Cleanup(ResetForTest)
	if got := LookupFull("1.0.0.1").City; got != "Sofia" {
		t.Fatalf("sanitize: %q want Sofia", got)
	}
}

func TestBuildBrokenThreshold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.bin")
	csv := "bad,bad,BG,,,X,,0,0,\nalsobad,x,BG,,,X,,0,0,\n1.0.0.0,1.0.0.255,BG,,,X,,0,0,\n"
	if _, err := buildDatabase(path, buildSources{CityV4: strings.NewReader(csv)}, defaultBuildLimits()); err == nil {
		t.Fatal("broken threshold must reject")
	}
}
