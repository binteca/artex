package main

import (
	"encoding/json"
	"testing"
)

func TestTankNightlyCoverage(t *testing.T) {
	const at = "2026-11-27T03:00:00Z"
	var missing *tankNightlyCoverage
	if !missing.valid(at) {
		t.Fatal("legacy receipt rejected")
	}
	fields := map[string]any{"ScheduledUTC": "2026-11-26T20:00:00Z", "CompletedUTC": "2026-11-26T20:35:00Z", "Bound": 121, "Enrolled": 111, "Covered": 111, "Mounted": 85, "MountedCovered": 78, "WithoutAnyBackup": 10}
	check := func(want bool) {
		t.Helper()
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var v tankNightlyCoverage
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if v.valid(at) != want {
			t.Errorf("unexpected validation for %s", raw)
		}
	}
	check(true)
	for key, value := range map[string]any{"Enrolled": 110, "Covered": 125, "MountedCovered": 1, "Bound": nil, "WithoutAnyBackup": 11, "CompletedUTC": "2026-11-28T12:00:00Z"} {
		orig := fields[key]
		fields[key] = value
		check(false)
		fields[key] = orig
	}
}
