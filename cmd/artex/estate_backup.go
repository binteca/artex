package main

import "time"

type tankNightlyCoverage struct {
	ScheduledUTC, CompletedUTC                                          string
	Bound, Mounted, Enrolled, Covered, MountedCovered, WithoutAnyBackup *int
}

func (c *tankNightlyCoverage) valid(observed string) bool {
	if c == nil {
		return true
	}
	start, e1 := time.Parse(time.RFC3339, c.ScheduledUTC)
	end, e2 := time.Parse(time.RFC3339, c.CompletedUTC)
	at, e3 := time.Parse(time.RFC3339, observed)
	if e1 != nil || e2 != nil || e3 != nil || end.Before(start) || end.After(at) {
		return false
	}
	for _, v := range []*int{c.Bound, c.Mounted, c.Enrolled, c.Covered, c.MountedCovered, c.WithoutAnyBackup} {
		if v == nil || *v < 0 || *v > 1000000 {
			return false
		}
	}
	return *c.Mounted <= *c.Bound && *c.Enrolled <= *c.Bound && *c.Covered <= *c.Enrolled &&
		*c.MountedCovered <= *c.Covered && *c.MountedCovered <= *c.Mounted &&
		*c.Covered-*c.MountedCovered <= *c.Bound-*c.Mounted && *c.WithoutAnyBackup <= *c.Bound-*c.Covered
}
