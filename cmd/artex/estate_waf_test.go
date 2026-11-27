package main

import (
	"strings"
	"testing"
)

func counts(alerts, hits int) *wafAlertCounts { return &wafAlertCounts{&alerts, &hits} }

func TestWAFCoverage(t *testing.T) {
	const at = "2026-11-27T02:12:00+02:00"
	first := wafDay{"2026-11-24", counts(500, 0), counts(6726, 82)}
	second := wafDay{"2026-11-25", counts(500, 0), counts(4216, 113)}
	third := wafDay{"2026-11-26", counts(500, 0), counts(5610, 11)}
	rows := []wafDay{first, second, third}
	text, err := wafCoverage(rows, at, 1500, 0)
	if err != nil || !strings.Contains(text, "206 HTTP 200 of 16552") || !strings.Contains(text, "0 HTTP 200 of 1500") {
		t.Fatal(text, err)
	}
	for _, days := range [][]wafDay{nil, {{Day: first.Day, Sample: first.Sample}}} {
		text, err := wafCoverage(days, at, 500, 0)
		if err != nil || !strings.Contains(text, "Full-day totals unverified") {
			t.Fatal(text, err)
		}
	}
	for _, bad := range [][]wafDay{
		{}, {first, first}, {second, first}, {{at[:10], counts(500, 0), counts(500, 0)}},
		{{first.Day, counts(500, 0), counts(600, 200)}}, {{first.Day, counts(500, 0), &wafAlertCounts{}}},
		{first, {Day: second.Day, Sample: second.Sample}}, {{first.Day, counts(400, 0), counts(800, 1)}},
	} {
		n := 0
		for _, d := range bad {
			n += *d.Sample.Alerts
		}
		if _, err := wafCoverage(bad, at, n, 0); err == nil {
			t.Error("accepted inconsistent WAF window", bad)
		}
	}
	if _, err := wafCoverage(rows, at, 1499, 0); err == nil {
		t.Fatal("accepted incorrect legacy sample count")
	}
}
