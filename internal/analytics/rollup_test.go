// internal/analytics/rollup_test.go
package analytics

import (
	"testing"
	"time"
)

// TestRollupTrapReportCoversWeek сторожит симметрию колец:
// ловушки обязаны агрегироваться и в часовых, и в суточных бакетах,
// иначе недельный и месячный отчёты остаются пустыми при живых сутках.
func TestRollupTrapReportCoversWeek(t *testing.T) {
	r := &Rollup{}
	now := time.Now().UTC()
	rec := EventRecord{
		StartTime:       now,
		StartTimeValid:  true,
		TarpitID:        "TARPIT:2222",
		TarpitIDValid:   true,
		IP:              "10.0.0.1",
		IPValid:         true,
		Country:         "France",
		ActualHoldSec:   30,
		ActualHoldValid: true,
		CloseReason:     "FIN",
	}
	r.Ingest(rec)

	for _, rng := range []ReportRange{Range24h, Range7d, Range30d} {
		rep := r.BuildTarpitReport(rng, 10)
		if len(rep) == 0 {
			t.Fatalf("trap report empty for range %s (bucket ring asymmetry?)", rng)
		}
		if rep[0].Port != "2222" || rep[0].Events != 1 || rep[0].HoldSumSec != 30 {
			t.Fatalf("unexpected trap report for %s: %+v", rng, rep[0])
		}
	}
}

// TestRollupStolenTime проверяет утилизированное время из бакетов по всем периодам.
// Главный источник плашек главной страницы обязан видеть каждое событие.
func TestRollupStolenTime(t *testing.T) {
	r := &Rollup{}
	rec := EventRecord{
		StartTime:       time.Now().UTC(),
		StartTimeValid:  true,
		ActualHoldSec:   42,
		ActualHoldValid: true,
	}
	r.Ingest(rec)

	st := r.BuildStolenTime()
	if st.HourSec != 42 || st.DaySec != 42 || st.WeekSec != 42 || st.MonthSec != 42 {
		t.Fatalf("stolen time mismatch across periods: %+v", st)
	}
}

// TestTopCloseReasonDeterministic сторожит tie-break: при равенстве голосов
// результат обязан быть стабильным между вызовами (лексически меньший код).
// Старый код без tie-break проваливал этот тест с вероятностью ~1-2^-100.
func TestTopCloseReasonDeterministic(t *testing.T) {
	tied := map[string]uint64{"FIN": 1, "TIMEOUT": 1}
	for i := 0; i < 100; i++ {
		if got := topCloseReason(tied); got != "FIN" {
			t.Fatalf("tie-break unstable: got %q, want FIN (iteration %d)", got, i)
		}
	}
	if got := topCloseReason(map[string]uint64{}); got != "—" {
		t.Fatalf("empty map: got %q, want —", got)
	}
	if got := topCloseReason(map[string]uint64{"FIN": 1, "TIMEOUT": 3}); got != "TIMEOUT" {
		t.Fatalf("clear winner: got %q, want TIMEOUT", got)
	}
}
