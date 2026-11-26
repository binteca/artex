package main

import (
	"encoding/json"
	"testing"
)

func TestContainerStartupUIDs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		regular string
		valid   bool
	}{
		{"all identities known", `{"Observed":217,"Root":34,"Unknown":0}`, true},
		{"some unknown", `{"Observed":3,"Root":1,"Unknown":2}`, true},
		{"empty population", `{"Observed":0,"Root":0,"Unknown":0}`, true},
		{"missing group", `null`, false},
		{"missing total", `{"Root":0,"Unknown":0}`, false},
		{"missing root count", `{"Observed":1,"Unknown":0}`, false},
		{"missing unknown count", `{"Observed":1,"Root":0}`, false},
		{"negative count", `{"Observed":1,"Root":-1,"Unknown":0}`, false},
		{"negative unknown", `{"Observed":1,"Root":0,"Unknown":-1}`, false},
		{"overlapping counts", `{"Observed":3,"Root":2,"Unknown":2}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var counts containerStartupUIDs
			if err := json.Unmarshal([]byte(`{"Regular":`+tc.regular+`,"Init":{"Observed":14,"Root":0,"Unknown":0}}`), &counts); err != nil {
				t.Fatal(err)
			}
			if counts.valid() != tc.valid {
				t.Errorf("valid = %t, want %t", counts.valid(), tc.valid)
			}
			counts.Init = nil
			if counts.valid() {
				t.Error("accepted missing init inventory")
			}
		})
	}
}
