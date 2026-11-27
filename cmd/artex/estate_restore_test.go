package main

import (
	"encoding/json"
	"testing"
)

func TestRestoreClassCounts(t *testing.T) {
	for _, tc := range []struct {
		input string
		valid bool
	}{
		{"null", true},
		{`{"Total":23,"Deny":4,"WarnOnly":19,"NoVerifiedBinding":0}`, true},
		{`{"Total":0,"Deny":0,"WarnOnly":0,"NoVerifiedBinding":0}`, true},
		{`{"Total":23,"Deny":4,"WarnOnly":19}`, false},
		{`{"Total":23,"Deny":23,"WarnOnly":19,"NoVerifiedBinding":0}`, false},
		{`{"Total":0,"Deny":-1,"WarnOnly":1,"NoVerifiedBinding":0}`, false},
	} {
		var counts *restoreClassCounts
		if err := json.Unmarshal([]byte(tc.input), &counts); err != nil {
			t.Fatal(err)
		}
		if counts.valid() != tc.valid {
			t.Errorf("unexpected validation for %s", tc.input)
		}
	}
}
