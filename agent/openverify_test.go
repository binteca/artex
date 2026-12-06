package agent

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func makePairwiseChoice(aToks, bToks []openAITopLogprob, fused bool) openAIChatChoice {
	var ch openAIChatChoice
	aBest := aToks[0].Token
	bBest := bToks[0].Token
	ch.Message.Content = "Reasoning.\n<score_A>" + aBest + "</score_A>\n<score_B>" + bBest + "</score_B>"
	if fused {
		fusedA := make([]openAITopLogprob, len(aToks))
		for i, x := range aToks {
			fusedA[i] = openAITopLogprob{Token: ">" + x.Token, Logprob: x.Logprob}
		}
		fusedB := make([]openAITopLogprob, len(bToks))
		for i, x := range bToks {
			fusedB[i] = openAITopLogprob{Token: ">" + x.Token, Logprob: x.Logprob}
		}
		ch.Logprobs = &struct {
			Content []openAITokenLogprob `json:"content"`
		}{
			Content: []openAITokenLogprob{
				{Token: "<score_A", Logprob: -0.01},
				{Token: ">" + aBest, Logprob: aToks[0].Logprob, TopLogprobs: fusedA},
				{Token: "</score_A>\n<score_B", Logprob: -0.01},
				{Token: ">" + bBest, Logprob: bToks[0].Logprob, TopLogprobs: fusedB},
				{Token: "</score_B>", Logprob: -0.01},
			},
		}
		return ch
	}
	ch.Logprobs = &struct {
		Content []openAITokenLogprob `json:"content"`
	}{
		Content: []openAITokenLogprob{
			{Token: "<score_A>", Logprob: -0.01},
			{Token: " ", Logprob: -0.01},
			{Token: aBest, Logprob: aToks[0].Logprob, TopLogprobs: aToks},
			{Token: "</score_A>\n<score_B>", Logprob: -0.01},
			{Token: "\n", Logprob: -0.01},
			{Token: bBest, Logprob: bToks[0].Logprob, TopLogprobs: bToks},
			{Token: "</score_B>", Logprob: -0.01},
		},
	}
	return ch
}

func TestOpenVerifyPairwiseLogprobsAndFusedTokens(t *testing.T) {
	ch := makePairwiseChoice(
		[]openAITopLogprob{{Token: "A", Logprob: math.Log(0.75)}, {Token: "B", Logprob: math.Log(0.25)}},
		[]openAITopLogprob{{Token: "T", Logprob: 0}},
		true,
	)
	sA, sB, usedLP := ExtractPairwiseScores(&ch)
	if !usedLP {
		t.Fatal("expected logprobs_used=true")
	}
	wantA := 18.75 / 19.0
	if math.Abs(sA-wantA) > 1e-5 {
		t.Fatalf("scoreA=%v want %v", sA, wantA)
	}
	if math.Abs(sB-0.0) > 1e-5 {
		t.Fatalf("scoreB=%v want 0", sB)
	}

	// Text fallback uses LAST tag and returns 0.5 when absent
	var fb openAIChatChoice
	fb.Message.Content = "Draft <score_A>T</score_A> Final <score_A>a</score_A><score_B>t</score_B>"
	fbA, fbB, fbLP := ExtractPairwiseScores(&fb)
	if fbLP || math.Abs(fbA-1.0) > 1e-6 || math.Abs(fbB-0.0) > 1e-6 {
		t.Fatalf("unexpected fallback scores: %v, %v, usedLP=%v", fbA, fbB, fbLP)
	}
	var empty openAIChatChoice
	empty.Message.Content = "No tags"
	eA, eB, eLP := ExtractPairwiseScores(&empty)
	if eLP || eA != 0.5 || eB != 0.5 {
		t.Fatalf("expected 0.5 defaults, got %v, %v, %v", eA, eB, eLP)
	}
}

func TestOpenVerifyInvertedProgressAndDetectors(t *testing.T) {
	var ch openAIChatChoice
	ch.Message.Content = "<c1>A</c1>\n<c2>J</c2>\n<c3>T</c3>"
	ch.Logprobs = &struct {
		Content []openAITokenLogprob `json:"content"`
	}{
		Content: []openAITokenLogprob{
			{Token: "<c1", Logprob: -0.01},
			{Token: ">A", Logprob: 0, TopLogprobs: []openAITopLogprob{{Token: ">A", Logprob: 0}}},
			{Token: "</c1>\n<c2>", Logprob: -0.01},
			{Token: "J", Logprob: 0, TopLogprobs: []openAITopLogprob{{Token: "J", Logprob: 0}}},
			{Token: "</c2>\n<c3>", Logprob: -0.01},
			{Token: "T", Logprob: 0, TopLogprobs: []openAITopLogprob{{Token: "T", Logprob: 0}}},
			{Token: "</c3>", Logprob: -0.01},
		},
	}
	scores, usedLP := ExtractProgressScores(&ch, 3)
	if !usedLP || len(scores) != 3 {
		t.Fatalf("scores=%v usedLP=%v", scores, usedLP)
	}
	if math.Abs(scores[0]-0.0) > 1e-5 || math.Abs(scores[1]-(9.0/19.0)) > 1e-5 || math.Abs(scores[2]-1.0) > 1e-5 {
		t.Fatalf("unexpected inverted scores: %v", scores)
	}

	var emptyContentZeroBased openAIChatChoice
	emptyContentZeroBased.Message.Content = ""
	emptyContentZeroBased.Logprobs = &struct {
		Content []openAITokenLogprob `json:"content"`
	}{
		Content: []openAITokenLogprob{
			{Token: "<c0>", Logprob: -0.01},
			{Token: "A", Logprob: 0, TopLogprobs: []openAITopLogprob{{Token: "A", Logprob: 0}}},
			{Token: "</c0>\n<c1>", Logprob: -0.01},
			{Token: "T", Logprob: 0, TopLogprobs: []openAITopLogprob{{Token: "T", Logprob: 0}}},
			{Token: "</c1>", Logprob: -0.01},
		},
	}
	zScores, zUsedLP := ExtractProgressScores(&emptyContentZeroBased, 2)
	if !zUsedLP || math.Abs(zScores[0]-0.0) > 1e-5 || math.Abs(zScores[1]-1.0) > 1e-5 {
		t.Fatalf("empty-content <c0> decode failed: scores=%v usedLP=%v", zScores, zUsedLP)
	}

	var bare openAIChatChoice
	bare.Message.Content = "A\nT"
	bareScores, bareLP := ExtractProgressScores(&bare, 2)
	if bareLP || math.Abs(bareScores[0]-0.0) > 1e-5 || math.Abs(bareScores[1]-1.0) > 1e-5 {
		t.Fatalf("unexpected bare line scores: %v", bareScores)
	}

	if plat, reg := DetectTrajectoryFlags([]float64{0.6, 0.45}); plat || !reg {
		t.Fatalf("expected regression=true, got plat=%v reg=%v", plat, reg)
	}
	if plat, reg := DetectTrajectoryFlags([]float64{0.8, 0.7}); plat || reg {
		t.Fatalf("expected non-regression on exact 0.10 drop [0.8, 0.7], got plat=%v reg=%v", plat, reg)
	}
	if plat, reg := DetectTrajectoryFlags([]float64{0.50, 0.51, 0.52}); !plat || reg {
		t.Fatalf("expected plateau=true, got plat=%v reg=%v", plat, reg)
	}
}

func TestOpenVerifyZeusRoutingAndEnv(t *testing.T) {
	var (
		mu          sync.Mutex
		seenPaths   []string
		seenProfile string
		seenAuth    string
	)
	zeus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		seenProfile = r.Header.Get("X-Zeus-Profile")
		seenAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/verify/criteria":
			_ = json.NewEncoder(w).Encode(OpenVerifyCriteriaResponse{Presets: builtinOpenVerifyPresets})
		case "/v1/verify/select":
			_ = json.NewEncoder(w).Encode(OpenVerifySelectResponse{
				VerificationID: "ov_zeus_sel",
				Mode:           "select",
				Domain:         "security_pentest",
				Index:          0,
				Best:           "PoC A",
				Scores:         []float64{0.92, 0.25},
				Ranking:        []int{0, 1},
				Pivots:         []int{0},
				NComparisons:   2,
				NEvaluations:   4,
				LogprobsUsed:   true,
			})
		case "/v1/verify/compare":
			_ = json.NewEncoder(w).Encode(OpenVerifyCompareResponse{
				VerificationID:    "ov_zeus_cmp",
				Mode:              "compare",
				Domain:            "security_pentest",
				RewardA:           0.88,
				RewardB:           0.22,
				PreferenceABeatsB: 0.66,
				Winner:            "A",
				LogprobsUsed:      true,
			})
		case "/v1/verify/track":
			_ = json.NewEncoder(w).Encode(OpenVerifyTrackResponse{
				VerificationID:  "ov_zeus_trk",
				Mode:            "track",
				Domain:          "security_pentest",
				Steps:           []string{"Recon complete", "Probed /admin without cookies: 403", "Retried /admin without cookies: 403"},
				Scores:          []float64{0.2, 0.21, 0.22},
				Final:           0.22,
				PlateauDetected: true,
				LogprobsUsed:    true,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer zeus.Close()

	t.Setenv("ARTEX_ZEUS_BASE_URL", zeus.URL+"/v1")
	t.Setenv("ARTEX_ZEUS_API_KEY", "zeus_artex_key")
	t.Setenv("ARTEX_ZEUS_PROFILE", "artex-pentest")

	client := NewOpenVerifyClientFromEnv()
	ctx := context.Background()

	crit, err := client.ListCriteria(ctx)
	if err != nil || crit.Presets["security_pentest"].ID != "security_pentest" {
		t.Fatalf("ListCriteria: %+v err=%v", crit, err)
	}
	sel, err := SelectBestFindingCandidate(ctx, client, "Pick valid SQLi PoC", []string{"PoC A", "PoC B"})
	if err != nil || sel.Index != 0 || sel.Domain != "security_pentest" {
		t.Fatalf("Select: %+v err=%v", sel, err)
	}
	cmp, err := CompareFindingReports(ctx, client, "Compare PoCs", "PoC A", "PoC B")
	if err != nil || cmp.Winner != "A" {
		t.Fatalf("Compare: %+v err=%v", cmp, err)
	}

	w := &Worker{}
	w.SetOpenVerifyClient(client)
	tracker := w.OpenVerifyProgressTracker("Exploit auth bypass")
	tracker.AddStep("Recon complete")
	tracker.AddStep("Probed /admin without cookies: 403")
	trk, err := tracker.Step(ctx, "Retried /admin without cookies: 403")
	if err != nil || !trk.PlateauDetected {
		t.Fatalf("Track: %+v err=%v", trk, err)
	}
	stop, reason := tracker.ShouldStop()
	if !stop || reason != "plateau_detected" {
		t.Fatalf("ShouldStop=(%v, %q), want (true, plateau_detected)", stop, reason)
	}
	if seenProfile != "artex-pentest" || seenAuth != "Bearer zeus_artex_key" || len(seenPaths) != 4 {
		t.Fatalf("profile=%q auth=%q paths=%v", seenProfile, seenAuth, seenPaths)
	}
}

func TestOpenVerifyStandaloneFallbackTournamentAndSwap(t *testing.T) {
	var (
		mu       sync.Mutex
		sawSwap  bool
		retried  bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Logprobs bool `json:"logprobs"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		first := !retried
		if first && req.Logprobs {
			retried = true
			mu.Unlock()
			http.Error(w, `{"error":"logprobs unsupported on probe"}`, 400)
			return
		}
		mu.Unlock()

		prompt := req.Messages[0].Content
		if strings.Contains(prompt, "Progress Scale (INVERTED") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "local-pentest-eval",
				"choices": []map[string]any{{
					"message": map[string]any{"content": "<c1>B</c1>\n<c2>J</c2>\n<c3>T</c3>"},
					"logprobs": map[string]any{
						"content": []map[string]any{
							{"token": "<c1>", "logprob": -0.01},
							{"token": "B", "logprob": 0, "top_logprobs": []map[string]any{{"token": "B", "logprob": 0}}},
							{"token": "</c1>\n<c2>", "logprob": -0.01},
							{"token": "J", "logprob": 0, "top_logprobs": []map[string]any{{"token": "J", "logprob": 0}}},
							{"token": "</c2>\n<c3>", "logprob": -0.01},
							{"token": "T", "logprob": 0, "top_logprobs": []map[string]any{{"token": "T", "logprob": 0}}},
							{"token": "</c3>", "logprob": -0.01},
						},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 20, "prompt_tokens_details": map[string]any{"cached_tokens": 60}},
			})
			return
		}

		idxA := strings.Index(prompt, "Candidate A:")
		idxB := strings.Index(prompt, "Candidate B:")
		slotA := prompt[idxA:idxB]
		slotB := prompt[idxB:]
		if strings.Contains(slotA, "WORST") || strings.Contains(slotA, "MID") {
			mu.Lock()
			sawSwap = true
			mu.Unlock()
		}
		rank := func(s string) string {
			switch {
			case strings.Contains(s, "BEST"):
				return "A"
			case strings.Contains(s, "MID"):
				return "J"
			default:
				return "T"
			}
		}
		lA, lB := rank(slotA), rank(slotB)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "local-pentest-eval",
			"choices": []any{makePairwiseChoice(
				[]openAITopLogprob{{Token: lA, Logprob: 0}},
				[]openAITopLogprob{{Token: lB, Logprob: 0}},
				true,
			)},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 10, "prompt_tokens_details": map[string]any{"cached_tokens": 50}},
		})
	}))
	defer srv.Close()

	client := NewOpenVerifyClient(OpenVerifyConfig{
		OpenAIBaseURL: srv.URL + "/v1",
		OpenAIAPIKey:  "sk-local-test",
		Model:         "local-pentest-eval",
		Domain:        "security_pentest",
	})
	ctx := context.Background()

	// N==1 shortcut
	single, err := client.Select(ctx, OpenVerifySelectRequest{
		Problem:    "Single PoC",
		Candidates: []string{"Only PoC"},
	})
	if err != nil || single.Index != 0 || single.NComparisons != 0 || len(single.Scores) != 1 || single.Scores[0] != 1.0 {
		t.Fatalf("N=1 shortcut failed: %+v err=%v", single, err)
	}

	var seed int64 = 11
	sel, err := client.Select(ctx, OpenVerifySelectRequest{
		Problem:      "Select verified PoC",
		Candidates:   []string{"WORST unverified guess", "BEST SQLi with HTTP dump", "MID partial reflection"},
		Criteria:     []OpenVerifyCriterion{{ID: "poc", Name: "PoC", Description: "Verify proof"}},
		NEvaluations: 2,
		Pivots:       2,
		Seed:         &seed,
	})
	if err != nil {
		t.Fatalf("Select failed: %v", err)
	}
	if sel.Index != 1 || sel.Ranking[0] != 1 || sel.Ranking[len(sel.Ranking)-1] != 0 {
		t.Fatalf("unexpected ranking: index=%d ranking=%v scores=%v", sel.Index, sel.Ranking, sel.Scores)
	}
	if sel.NComparisons != 3 {
		t.Fatalf("N=3 NComparisons=%d, want 3 (deduplicated)", sel.NComparisons)
	}

	selTwo, err := client.Select(ctx, OpenVerifySelectRequest{
		Problem:      "Select verified PoC from 2",
		Candidates:   []string{"WORST unverified guess", "BEST SQLi with HTTP dump"},
		Criteria:     []OpenVerifyCriterion{{ID: "poc", Name: "PoC", Description: "Verify proof"}},
		NEvaluations: 2,
		Pivots:       2,
		Seed:         &seed,
	})
	if err != nil {
		t.Fatalf("N=2 Select failed: %v", err)
	}
	if selTwo.Index != 1 || selTwo.NComparisons != 1 {
		t.Fatalf("N=2 got index=%d NComparisons=%d, want index=1 NComparisons=1", selTwo.Index, selTwo.NComparisons)
	}
	if !sawSwap || sel.TokenUsage.Calls == 0 || sel.TokenUsage.CachedInputTokens == 0 {
		t.Fatalf("expected slot swap and cached token telemetry, sawSwap=%v usage=%+v", sawSwap, sel.TokenUsage)
	}

	trk, err := client.Track(ctx, OpenVerifyTrackRequest{
		Problem:      "Track pentest progress",
		Steps:        []string{"Step 1: scanned", "Step 2: found endpoint", "Step 3: extracted PoC"},
		NEvaluations: 2,
	})
	if err != nil {
		t.Fatalf("Track failed: %v", err)
	}
	if len(trk.Scores) != 3 || math.Abs(trk.Final-1.0) > 1e-5 || trk.PlateauDetected || trk.RegressionDetected {
		t.Fatalf("unexpected track response: %+v", trk)
	}
}
