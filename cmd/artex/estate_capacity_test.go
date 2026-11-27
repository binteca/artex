package main

import (
	"encoding/json"
	"testing"
)

func TestTankInodeStatus(t *testing.T) {
	const observed = "2026-11-26T06:17:00Z"
	for _, tc := range []struct{ name, input, want string }{
		{"old or unreachable", "null", "unobserved"},
		{"Tank observation", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":524288,"AvailableInodes":1808,"AvailableBytes":1145779773440}`, "below 1% free"},
		{"exhausted", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":100,"AvailableInodes":0,"AvailableBytes":0}`, "below 1% free"},
		{"exactly one percent", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":100,"AvailableInodes":1,"AvailableBytes":0}`, "at least 1% free"},
		{"fractional boundary", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":101,"AvailableInodes":1,"AvailableBytes":50}`, "below 1% free"},
		{"large counters", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":18446744073709551615,"AvailableInodes":18446744073709551615,"AvailableBytes":0}`, "at least 1% free"},
		{"missing free count", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":100,"AvailableBytes":80}`, ""},
		{"missing byte count", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":100,"AvailableInodes":1}`, ""},
		{"invalid total", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":0,"AvailableInodes":0,"AvailableBytes":0}`, ""},
		{"inverted counts", `{"MeasuredAt":"2026-11-26T06:17:20Z","TotalInodes":100,"AvailableInodes":101,"AvailableBytes":80}`, ""},
		{"stale", `{"MeasuredAt":"2026-11-25T06:17:20Z","TotalInodes":100,"AvailableInodes":50,"AvailableBytes":100}`, ""},
		{"future", `{"MeasuredAt":"2026-11-26T07:17:20Z","TotalInodes":100,"AvailableInodes":50,"AvailableBytes":100}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c *tankBackupCapacity
			if err := json.Unmarshal([]byte(tc.input), &c); err != nil {
				t.Fatal(err)
			}
			got, err := c.inodeStatus(observed)
			if (err != nil) != (tc.want == "") || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestTankMeasurementPreservesCollectorTimestamp(t *testing.T) {
	const timestamp = "2026-11-26T06:23:03.946360+00:00"
	var c tankBackupCapacity
	if err := json.Unmarshal([]byte(`{"MeasuredAt":"`+timestamp+`","TotalInodes":100,"AvailableInodes":0,"AvailableBytes":80}`), &c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.inodeStatus(timestamp); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct{ MeasuredAt string }
	if err := json.Unmarshal(encoded, &receipt); err != nil || receipt.MeasuredAt != timestamp {
		t.Fatalf("returned timestamp %q, error %v", receipt.MeasuredAt, err)
	}
}

func TestIndependentTankFilesystems(t *testing.T) {
	const observed = "2026-11-27T00:56:13Z"
	var archive, nightly tankBackupCapacity
	for _, tc := range []struct {
		dst  *tankBackupCapacity
		json string
	}{
		{&archive, `{"MeasuredAt":"2026-11-27T00:56:13Z","TotalInodes":524288,"AvailableInodes":1792,"AvailableBytes":321057107968}`},
		{&nightly, `{"MeasuredAt":"2026-11-27T00:56:13Z","TotalInodes":3145728,"AvailableInodes":2681724,"AvailableBytes":362328825856}`},
	} {
		if err := json.Unmarshal([]byte(tc.json), tc.dst); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		a, b *tankBackupCapacity
		want tankInodeStatuses
	}{
		{&nightly, &archive, tankInodeStatuses{"at least 1% free", "below 1% free"}},
		{&nightly, nil, tankInodeStatuses{"at least 1% free", "unobserved"}},
		{nil, &archive, tankInodeStatuses{"unobserved", "below 1% free"}},
	} {
		got, err := classifyTankInodes(observed, tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
		}
	}
	archive.MeasuredAt = "2026-11-26T00:56:13Z"
	if _, err := classifyTankInodes(observed, &nightly, &archive); err == nil {
		t.Fatal("accepted a stale archive measurement")
	}
}
