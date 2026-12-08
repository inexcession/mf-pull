package clock_test

import (
	"sync"
	"testing"
	"time"

	"mf-pull/internal/clock"
)

func TestTokyo(t *testing.T) {
	loc := clock.Tokyo()
	if loc == nil {
		t.Fatal("Tokyo() returned nil")
	}

	utcTime := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	_, offset := utcTime.In(loc).Zone()
	if offset != 9*3600 {
		t.Fatalf("Tokyo() offset = %d, want %d", offset, 9*3600)
	}
}

func TestTokyoDate(t *testing.T) {
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{
			name: "before midnight JST (14:59:59 UTC)",
			in:   time.Date(2026, 4, 10, 14, 59, 59, 0, time.UTC),
			want: "2026-04-10",
		},
		{
			name: "at midnight JST (15:00:00 UTC)",
			in:   time.Date(2026, 4, 10, 15, 0, 0, 0, time.UTC),
			want: "2026-04-11",
		},
		{
			name: "month boundary rollover",
			in:   time.Date(2026, 1, 31, 15, 0, 0, 0, time.UTC),
			want: "2026-02-01",
		},
		{
			name: "negative offset input normalized to JST",
			in:   time.Date(2026, 5, 1, 10, 30, 0, 0, time.FixedZone("EST", -5*3600)),
			want: "2026-05-02",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := clock.TokyoDate(tc.in); got != tc.want {
				t.Fatalf("TokyoDate(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSystemClock(t *testing.T) {
	var clk clock.Clock = clock.SystemClock{}
	before := time.Now()
	now := clk.Now()
	after := time.Now()

	if now.Before(before) || now.After(after) {
		t.Fatalf("SystemClock.Now() = %v outside [%v, %v]", now, before, after)
	}
}

func TestFixedClock(t *testing.T) {
	start := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	fc := clock.NewFixed(start)

	var clk clock.Clock = fc
	if got := clk.Now(); !got.Equal(start) {
		t.Fatalf("initial Now() = %v, want %v", got, start)
	}

	fc.Advance(45 * time.Minute)
	wantAdvanced := start.Add(45 * time.Minute)
	if got := fc.Now(); !got.Equal(wantAdvanced) {
		t.Fatalf("after Advance Now() = %v, want %v", got, wantAdvanced)
	}

	next := time.Date(2026, 7, 2, 12, 30, 0, 0, time.UTC)
	fc.Set(next)
	if got := fc.Now(); !got.Equal(next) {
		t.Fatalf("after Set Now() = %v, want %v", got, next)
	}
}

func TestFixedClockConcurrent(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fc := clock.NewFixed(start)

	const goroutines = 8
	const iterations = 200

	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	for i := range goroutines {
		go func(id int) {
			defer wg.Done()
			for j := range iterations {
				if j%2 == 0 {
					fc.Advance(time.Second)
				} else {
					fc.Set(start.Add(time.Duration(id*iterations+j) * time.Second))
				}
			}
		}(i)

		go func() {
			defer wg.Done()
			for range iterations {
				got := fc.Now()
				if got.IsZero() {
					t.Error("FixedClock.Now() returned zero time")
					return
				}
			}
		}()
	}

	wg.Wait()
}
