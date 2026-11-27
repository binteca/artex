package main

import (
	"errors"
	"fmt"
	"time"
)

type wafAlertCounts struct {
	Alerts  *int
	HTTP200 *int
}

func (c *wafAlertCounts) valid() bool {
	return c != nil && c.Alerts != nil && c.HTTP200 != nil && *c.HTTP200 >= 0 && *c.Alerts >= *c.HTTP200 && *c.Alerts <= 1_000_000_000
}

type wafDay struct {
	Day      string
	Sample   *wafAlertCounts
	Restored *wafAlertCounts `json:",omitempty"`
}

func wafCoverage(days []wafDay, observed string, sampled, hits int) (string, error) {
	if sampled < 0 || hits < 0 || hits > sampled {
		return "", errors.New("inconsistent sampled WAF counts")
	}
	summary := fmt.Sprintf("Sampled private-file alerts: %d HTTP 200 of %d. Full-day totals unverified.", hits, sampled)
	if days == nil {
		return summary, nil
	}
	stamp, err := time.Parse(time.RFC3339Nano, observed)
	if err != nil || len(days) == 0 || len(days) > 31 {
		return "", errors.New("invalid WAF observation interval")
	}
	today := stamp.UTC().Format(time.DateOnly)
	previous := ""
	var nSample, nHits, fullDays int
	var nTotal, nFullHits int64
	for _, row := range days {
		_, err := time.Parse(time.DateOnly, row.Day)
		if err != nil || row.Day <= previous || row.Day > today || !row.Sample.valid() || *row.Sample.Alerts > 500 {
			return "", errors.New("invalid WAF sample date or counts")
		}
		previous = row.Day
		nSample += *row.Sample.Alerts
		nHits += *row.Sample.HTTP200
		if row.Restored != nil {
			full := row.Restored
			if row.Day == today || !full.valid() || *row.Sample.Alerts != min(500, *full.Alerts) || *full.HTTP200 < *row.Sample.HTTP200 || *full.Alerts-*full.HTTP200 < *row.Sample.Alerts-*row.Sample.HTTP200 {
				return "", errors.New("restored WAF totals do not cover the completed day's sample")
			}
			fullDays++
			nTotal += int64(*full.Alerts)
			nFullHits += int64(*full.HTTP200)
		}
	}
	if nSample != sampled || nHits != hits || (fullDays != 0 && fullDays != len(days)) {
		return "", errors.New("WAF window and sample are inconsistent")
	}
	if fullDays != 0 {
		summary = fmt.Sprintf("Restored daily logs %s through %s UTC (%d dates): %d HTTP 200 of %d private-file alerts. Sample for those dates: %d HTTP 200 of %d.", days[0].Day, days[len(days)-1].Day, fullDays, nFullHits, nTotal, hits, sampled)
	}
	return summary, nil
}
