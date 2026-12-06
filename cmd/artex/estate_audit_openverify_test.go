package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifyEstateAuditReview(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/verify/track" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Zeus-Profile") != "artex-pentest" {
			t.Errorf("X-Zeus-Profile = %q, want artex-pentest", r.Header.Get("X-Zeus-Profile"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"verification_id": "ov_audit_1",
			"mode":            "track",
			"domain":          "security_pentest",
			"steps":           []string{"Observed Facts JSON: {\"Nodes\":3}", "Generated Audit Review: Verified 3 nodes."},
			"scores":          []float64{0.5, 0.95},
			"final":           0.95,
		})
	}))
	defer srv.Close()

	res, err := verifyEstateAuditReview(context.Background(), "", srv.URL+"/v1", "zk-test", `{"Nodes":3}`, "Verified 3 nodes.")
	if err != nil {
		t.Fatalf("verifyEstateAuditReview: %v", err)
	}
	if res.VerificationID != "ov_audit_1" || res.Final != 0.95 {
		t.Fatalf("unexpected result: %+v", res)
	}
}
