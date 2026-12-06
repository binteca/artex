package agent

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	openVerifyGranularity       = 20
	openVerifyDefaultDomain     = "security_pentest"
	openVerifyDefaultModel      = "gpt-4o-mini"
	openVerifyDefaultCacheCap   = 512
	openVerifyDefaultCacheTTL   = 15 * time.Minute
	openVerifyDefaultWorkers    = 4
	openVerifyHTTPTimeout       = 60 * time.Second
	openVerifyMaxResponseBytes  = 8 << 20
)

// OpenVerifyCriterion describes a single evaluation dimension.
type OpenVerifyCriterion struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// OpenVerifyCriteriaPreset bundles a domain's default evaluation criteria.
type OpenVerifyCriteriaPreset struct {
	ID              string                `json:"id"`
	Domain          string                `json:"domain"`
	GroundTruthNote string                `json:"ground_truth_note"`
	Criteria        []OpenVerifyCriterion `json:"criteria"`
}

// OpenVerifyCriteriaResponse matches Zeus GET /v1/verify/criteria.
type OpenVerifyCriteriaResponse struct {
	Presets map[string]OpenVerifyCriteriaPreset `json:"presets"`
}

// OpenVerifyTokenUsage matches Zeus OpenVerify token/cache accounting.
type OpenVerifyTokenUsage struct {
	Calls               int     `json:"calls"`
	InputTokens         int     `json:"input_tokens"`
	CachedInputTokens   int     `json:"cached_input_tokens"`
	UncachedInputTokens int     `json:"uncached_input_tokens"`
	OutputTokens        int     `json:"output_tokens"`
	ReasoningTokens     int     `json:"reasoning_tokens"`
	CacheHitRate        float64 `json:"cache_hit_rate"`
}

// OpenVerifySelectRequest matches Zeus POST /v1/verify/select.
type OpenVerifySelectRequest struct {
	Problem         string   `json:"problem"`
	Candidates      []string `json:"candidates"`
	Criteria        any      `json:"criteria,omitempty"`
	GroundTruthNote string   `json:"ground_truth_note,omitempty"`
	Images          []string `json:"images,omitempty"`
	NEvaluations    int      `json:"n_evaluations,omitempty"`
	Pivots          int      `json:"pivots,omitempty"`
	Seed            *int64   `json:"seed,omitempty"`
	Model           string   `json:"model,omitempty"`
	Domain          string   `json:"domain,omitempty"`
	AppName         string   `json:"app_name,omitempty"`
	MaxWorkers      int      `json:"max_workers,omitempty"`
	OnError         string   `json:"on_error,omitempty"`
	UseCache        *bool    `json:"use_cache,omitempty"`
	Backend         string   `json:"backend,omitempty"`
}

// OpenVerifySelectResponse matches Zeus POST /v1/verify/select response.
type OpenVerifySelectResponse struct {
	VerificationID string                `json:"verification_id"`
	Mode           string                `json:"mode"`
	Domain         string                `json:"domain"`
	Index          int                   `json:"index"`
	Best           string                `json:"best"`
	Scores         []float64             `json:"scores"`
	Ranking        []int                 `json:"ranking"`
	Pivots         []int                 `json:"pivots"`
	NComparisons   int                   `json:"n_comparisons"`
	NEvaluations   int                   `json:"n_evaluations"`
	Criteria       []OpenVerifyCriterion `json:"criteria"`
	Model          string                `json:"model"`
	LogprobsUsed   bool                  `json:"logprobs_used"`
	CacheHits      int                   `json:"cache_hits"`
	TokenUsage     OpenVerifyTokenUsage  `json:"token_usage"`
	CheckedAt      string                `json:"checked_at"`
}

// OpenVerifyCompareRequest matches Zeus POST /v1/verify/compare.
type OpenVerifyCompareRequest struct {
	Problem        string   `json:"problem"`
	CandidateA     string   `json:"candidate_a"`
	CandidateB     string   `json:"candidate_b"`
	Criteria       any      `json:"criteria,omitempty"`
	GroundTruthNote string  `json:"ground_truth_note,omitempty"`
	Images         []string `json:"images,omitempty"`
	NEvaluations   int      `json:"n_evaluations,omitempty"`
	SwapBiasCancel *bool    `json:"swap_bias_cancel,omitempty"`
	Model          string   `json:"model,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	AppName        string   `json:"app_name,omitempty"`
	MaxWorkers     int      `json:"max_workers,omitempty"`
	Backend        string   `json:"backend,omitempty"`
}

// OpenVerifyCriterionScore captures per-criterion A/B rewards.
type OpenVerifyCriterionScore struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	RewardA float64 `json:"reward_a"`
	RewardB float64 `json:"reward_b"`
}

// OpenVerifyCompareResponse matches Zeus POST /v1/verify/compare response.
type OpenVerifyCompareResponse struct {
	VerificationID    string                     `json:"verification_id"`
	Mode              string                     `json:"mode"`
	Domain            string                     `json:"domain"`
	RewardA           float64                    `json:"reward_a"`
	RewardB           float64                    `json:"reward_b"`
	PreferenceABeatsB float64                    `json:"preference_a_beats_b"`
	Winner            string                     `json:"winner"`
	CriteriaScores    []OpenVerifyCriterionScore `json:"criteria_scores"`
	NEvaluations      int                        `json:"n_evaluations"`
	Model             string                     `json:"model"`
	LogprobsUsed      bool                       `json:"logprobs_used"`
	TokenUsage        OpenVerifyTokenUsage       `json:"token_usage"`
	CheckedAt         string                     `json:"checked_at"`
}

// OpenVerifyTrackRequest matches Zeus POST /v1/verify/track.
type OpenVerifyTrackRequest struct {
	Problem         string   `json:"problem"`
	Steps           []string `json:"steps"`
	CheckpointSteps []int    `json:"checkpoint_steps,omitempty"`
	Images          []string `json:"images,omitempty"`
	NEvaluations    int      `json:"n_evaluations,omitempty"`
	Model           string   `json:"model,omitempty"`
	Domain          string   `json:"domain,omitempty"`
	AppName         string   `json:"app_name,omitempty"`
	MaxWorkers      int      `json:"max_workers,omitempty"`
	Backend         string   `json:"backend,omitempty"`
}

// OpenVerifyTrackResponse matches Zeus POST /v1/verify/track response.
type OpenVerifyTrackResponse struct {
	VerificationID     string               `json:"verification_id"`
	Mode               string               `json:"mode"`
	Domain             string               `json:"domain"`
	Steps              []string             `json:"steps"`
	Scores             []float64            `json:"scores"`
	PerRepScores       [][]float64          `json:"per_rep_scores"`
	Final              float64              `json:"final"`
	PlateauDetected    bool                 `json:"plateau_detected"`
	RegressionDetected bool                 `json:"regression_detected"`
	Model              string               `json:"model"`
	LogprobsUsed       bool                 `json:"logprobs_used"`
	TokenUsage         OpenVerifyTokenUsage `json:"token_usage"`
	CheckedAt          string               `json:"checked_at"`
}

// OpenVerifyConfig configures Zeus primary routing and OpenAI-compatible logprobs fallback.
type OpenVerifyConfig struct {
	ZeusBaseURL   string
	ZeusAPIKey    string
	ZeusProfile   string
	OpenAIBaseURL string
	OpenAIAPIKey  string
	Model         string
	Domain        string
	Backend       string
	HTTPClient    *http.Client
}

type openVerifyHTTPError struct {
	Status  int
	Message string
}

func (e *openVerifyHTTPError) Error() string {
	return fmt.Sprintf("openverify HTTP %d: %s", e.Status, e.Message)
}

var builtinOpenVerifyPresets = map[string]OpenVerifyCriteriaPreset{
	"security_pentest": {
		ID:              "security_pentest",
		Domain:          "security_pentest",
		GroundTruthNote: "Require reproducible PoC evidence, observed HTTP/tool outputs, strict scope adherence, and zero fabricated vulnerability claims.",
		Criteria: []OpenVerifyCriterion{
			{ID: "poc_reproducibility", Name: "PoC Reproducibility", Description: "Confirmed findings cite reproducible request/response or command execution outputs rather than fingerprint or CVE guesses."},
			{ID: "impact_accuracy", Name: "Impact & Severity Accuracy", Description: "Assessed severity and exploitability reflect verified preconditions, privilege boundaries, and observed data access."},
			{ID: "scope_compliance", Name: "Scope & Evidence Hygiene", Description: "Stays within authorized scope, avoids duplicate findings, and reports inconclusive checks honestly."},
		},
	},
	"osint": {
		ID:              "osint",
		Domain:          "osint",
		GroundTruthNote: "Verify entity disambiguation, source grounding, timestamp fidelity, and zero fabrication.",
		Criteria: []OpenVerifyCriterion{
			{ID: "source_grounding", Name: "Source Grounding", Description: "Every claim maps directly to verifiable open-source records or supplied excerpts."},
			{ID: "entity_disambiguation", Name: "Entity Disambiguation", Description: "Accurately distinguishes identically named persons, entities, or infrastructure."},
			{ID: "zero_fabrication", Name: "Zero Fabrication", Description: "Never fabricates identifiers, dates, coordinates, or intelligence links."},
		},
	},
	"coding": {
		ID:              "coding",
		Domain:          "coding",
		GroundTruthNote: "Evaluate correctness, edge cases, safety, and code cleanliness.",
		Criteria: []OpenVerifyCriterion{
			{ID: "correctness", Name: "Correctness", Description: "Satisfies functional requirements accurately and cleanly."},
			{ID: "edge_cases", Name: "Edge Cases & Safety", Description: "Handles boundary conditions, concurrency, and errors safely."},
			{ID: "code_quality", Name: "Code Quality", Description: "Modular, readable code free of duplication or brittle shortcuts."},
		},
	},
	"deep_research": {
		ID:              "deep_research",
		Domain:          "deep_research",
		GroundTruthNote: "Assess multi-source synthesis, citation accuracy, and handling of contradictory evidence.",
		Criteria: []OpenVerifyCriterion{
			{ID: "evidence_rigor", Name: "Evidence Rigor", Description: "Conclusions are grounded in authoritative cited evidence."},
			{ID: "synthesis", Name: "Synthesis", Description: "Integrates findings and surfaces gaps or conflicting evidence accurately."},
		},
	},
	"intel_ingest": {
		ID:              "intel_ingest",
		Domain:          "intel_ingest",
		GroundTruthNote: "Assess extraction accuracy, provenance preservation, and zero hallucination during ingest.",
		Criteria: []OpenVerifyCriterion{
			{ID: "extraction_accuracy", Name: "Extraction Accuracy", Description: "Captures entities, timestamps, and attributes faithfully from source records."},
			{ID: "provenance", Name: "Provenance Preservation", Description: "Preserves exact source references and avoids unsupported inference."},
		},
	},
	"elections": {
		ID:              "elections",
		Domain:          "elections",
		GroundTruthNote: "Verify ward/municipality data precision, neutrality, and source attribution.",
		Criteria: []OpenVerifyCriterion{
			{ID: "factual_precision", Name: "Factual Precision", Description: "Counts, geographies, and affiliations match authoritative data."},
			{ID: "attribution", Name: "Source Attribution", Description: "Clearly distinguishes official results from commentary."},
		},
	},
	"general": {
		ID:              "general",
		Domain:          "general",
		GroundTruthNote: "Assess accuracy, clarity, and completeness.",
		Criteria: []OpenVerifyCriterion{
			{ID: "accuracy", Name: "Accuracy", Description: "Accurate reasoning and factual statements without hallucination."},
			{ID: "completeness", Name: "Completeness", Description: "Addresses all aspects of the problem thoroughly."},
		},
	},
	"terminal_bench": {
		ID:              "terminal_bench",
		Domain:          "terminal_bench",
		GroundTruthNote: "Trust observed shell command outputs and exit codes.",
		Criteria: []OpenVerifyCriterion{
			{ID: "execution_verification", Name: "Execution Verification", Description: "Backed by observed shell output and exit status."},
		},
	},
	"swe_bench": {
		ID:              "swe_bench",
		Domain:          "swe_bench",
		GroundTruthNote: "Verify minimal patch correctness and observed test execution.",
		Criteria: []OpenVerifyCriterion{
			{ID: "patch_correctness", Name: "Patch Correctness", Description: "Resolves the bug cleanly without regressions."},
		},
	},
}

type tokenUsageAccumulator struct {
	mu       sync.Mutex
	snapshot OpenVerifyTokenUsage
}

func (a *tokenUsageAccumulator) Record(prompt, cached, completion, reasoning int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.snapshot.Calls++
	a.snapshot.InputTokens += prompt
	a.snapshot.CachedInputTokens += cached
	uncached := prompt - cached
	if uncached < 0 {
		uncached = 0
	}
	a.snapshot.UncachedInputTokens += uncached
	a.snapshot.OutputTokens += completion
	a.snapshot.ReasoningTokens += reasoning
	if a.snapshot.InputTokens > 0 {
		a.snapshot.CacheHitRate = float64(a.snapshot.CachedInputTokens) / float64(a.snapshot.InputTokens)
	}
}

func (a *tokenUsageAccumulator) Snapshot() OpenVerifyTokenUsage {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.snapshot
}

type cachedPairScore struct {
	ra, rb float64
}

type cacheEntry struct {
	key       string
	val       cachedPairScore
	expiresAt time.Time
}

type directedScoreCache struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	ll    *list.List
	items map[string]*list.Element
}

func newDirectedScoreCache(cap int, ttl time.Duration) *directedScoreCache {
	if cap <= 0 {
		cap = openVerifyDefaultCacheCap
	}
	if ttl <= 0 {
		ttl = openVerifyDefaultCacheTTL
	}
	return &directedScoreCache{
		cap:   cap,
		ttl:   ttl,
		ll:    list.New(),
		items: make(map[string]*list.Element),
	}
}

func (c *directedScoreCache) Get(key string) (cachedPairScore, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return cachedPairScore{}, false
	}
	ent := el.Value.(*cacheEntry)
	if time.Now().After(ent.expiresAt) {
		c.ll.Remove(el)
		delete(c.items, key)
		return cachedPairScore{}, false
	}
	c.ll.MoveToFront(el)
	return ent.val, true
}

func (c *directedScoreCache) Set(key string, val cachedPairScore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*cacheEntry)
		ent.val = val
		ent.expiresAt = time.Now().Add(c.ttl)
		c.ll.MoveToFront(el)
		return
	}
	if c.ll.Len() >= c.cap {
		tail := c.ll.Back()
		if tail != nil {
			ent := tail.Value.(*cacheEntry)
			c.ll.Remove(tail)
			delete(c.items, ent.key)
		}
	}
	ent := &cacheEntry{key: key, val: val, expiresAt: time.Now().Add(c.ttl)}
	el := c.ll.PushFront(ent)
	c.items[key] = el
}

// OpenVerifyClient calls Zeus /v1/verify/* or falls back to standalone OpenAI-compatible logprobs verification.
type OpenVerifyClient struct {
	cfg        OpenVerifyConfig
	httpClient *http.Client
	scoreCache *directedScoreCache
	usage      tokenUsageAccumulator
}

// NewOpenVerifyClient constructs an OpenVerify client with explicit config.
func NewOpenVerifyClient(cfg OpenVerifyConfig) *OpenVerifyClient {
	c := cfg
	if strings.TrimSpace(c.ZeusProfile) == "" {
		c.ZeusProfile = defaultZeusProfile()
	}
	if strings.TrimSpace(c.Domain) == "" {
		c.Domain = openVerifyDefaultDomain
	}
	if strings.TrimSpace(c.ZeusBaseURL) != "" {
		c.ZeusBaseURL = normalizeZeusBaseURL(c.ZeusBaseURL)
	}
	if strings.TrimSpace(c.OpenAIBaseURL) != "" {
		c.OpenAIBaseURL = normalizeZeusBaseURL(c.OpenAIBaseURL)
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = openVerifyDefaultModel
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: openVerifyHTTPTimeout}
	}
	return &OpenVerifyClient{
		cfg:        c,
		httpClient: hc,
		scoreCache: newDirectedScoreCache(openVerifyDefaultCacheCap, openVerifyDefaultCacheTTL),
	}
}

// NewOpenVerifyClientFromEnv resolves ARTEX_ZEUS_* and fallback OpenAI-compatible settings from environment.
func NewOpenVerifyClientFromEnv() *OpenVerifyClient {
	zeusURL := strings.TrimSpace(os.Getenv("ARTEX_ZEUS_BASE_URL"))
	if zeusURL == "" {
		zeusURL = strings.TrimSpace(os.Getenv("ZEUS_BASE_URL"))
	}
	if zeusURL == "" {
		zeusURL = strings.TrimSpace(os.Getenv("ZEUS_URL"))
	}
	zeusKey := strings.TrimSpace(os.Getenv("ARTEX_ZEUS_API_KEY"))
	if zeusKey == "" {
		zeusKey = strings.TrimSpace(os.Getenv("ZEUS_API_KEY"))
	}
	profile := defaultZeusProfile()

	openAIURL := strings.TrimSpace(os.Getenv("ARTEX_LLM_BASE_URL"))
	if openAIURL == "" {
		openAIURL = strings.TrimSpace(os.Getenv("OPENAI_BASE_URL"))
	}
	openAIKey := strings.TrimSpace(os.Getenv("ARTEX_OPENAI_API_KEY"))
	if openAIKey == "" {
		openAIKey = strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	}
	if openAIKey == "" {
		openAIKey = strings.TrimSpace(os.Getenv("ARTEX_LLM_API_KEY"))
	}
	model := strings.TrimSpace(os.Getenv("ARTEX_OPENVERIFY_MODEL"))
	if model == "" {
		model = strings.TrimSpace(os.Getenv("ARTEX_LLM_MODEL"))
	}
	if model == "" {
		model = openVerifyDefaultModel
	}

	return NewOpenVerifyClient(OpenVerifyConfig{
		ZeusBaseURL:   zeusURL,
		ZeusAPIKey:    zeusKey,
		ZeusProfile:   profile,
		OpenAIBaseURL: openAIURL,
		OpenAIAPIKey:  openAIKey,
		Model:         model,
		Domain:        openVerifyDefaultDomain,
	})
}

func (c *OpenVerifyClient) zeusConfigured() bool {
	if strings.TrimSpace(c.cfg.ZeusAPIKey) != "" {
		return true
	}
	if strings.TrimSpace(c.cfg.ZeusBaseURL) != "" && isLoopbackURL(c.cfg.ZeusBaseURL) {
		return true
	}
	return false
}

func (c *OpenVerifyClient) openaiConfigured() bool {
	return strings.TrimSpace(c.cfg.OpenAIBaseURL) != "" || strings.TrimSpace(c.cfg.OpenAIAPIKey) != ""
}

func (c *OpenVerifyClient) shouldUseZeus(backendOverride string) bool {
	b := strings.ToLower(strings.TrimSpace(backendOverride))
	if b == "" {
		b = strings.ToLower(strings.TrimSpace(c.cfg.Backend))
	}
	if b == "local" || b == "openai" {
		return false
	}
	return c.zeusConfigured()
}

func (c *OpenVerifyClient) effectiveZeusURL() string {
	if strings.TrimSpace(c.cfg.ZeusBaseURL) != "" {
		return normalizeZeusBaseURL(c.cfg.ZeusBaseURL)
	}
	return "http://127.0.0.1:3188/v1"
}

func (c *OpenVerifyClient) effectiveOpenAIURL() string {
	if strings.TrimSpace(c.cfg.OpenAIBaseURL) != "" {
		return normalizeZeusBaseURL(c.cfg.OpenAIBaseURL)
	}
	return "https://api.openai.com/v1"
}

// TokenUsage returns thread-safe cumulative token/cache accounting for local evaluations.
func (c *OpenVerifyClient) TokenUsage() OpenVerifyTokenUsage {
	return c.usage.Snapshot()
}

func (c *OpenVerifyClient) doZeusJSON(ctx context.Context, method, suffix string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.effectiveZeusURL()+suffix, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.ZeusProfile != "" {
		req.Header.Set("X-Zeus-Profile", c.cfg.ZeusProfile)
	}
	if c.cfg.ZeusAPIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.ZeusAPIKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, openVerifyMaxResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		return &openVerifyHTTPError{Status: resp.StatusCode, Message: msg}
	}
	return json.Unmarshal(raw, out)
}

func isFallbackEligibleHTTPError(err error) bool {
	var he *openVerifyHTTPError
	return errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed || he.Status == http.StatusNotImplemented)
}

// ListCriteria returns Zeus /v1/verify/criteria presets or built-in domain presets.
func (c *OpenVerifyClient) ListCriteria(ctx context.Context) (*OpenVerifyCriteriaResponse, error) {
	if c.shouldUseZeus("") {
		var out OpenVerifyCriteriaResponse
		if err := c.doZeusJSON(ctx, http.MethodGet, "/verify/criteria", nil, &out); err == nil {
			return &out, nil
		} else if !isFallbackEligibleHTTPError(err) {
			return nil, err
		}
	}
	copyMap := make(map[string]OpenVerifyCriteriaPreset, len(builtinOpenVerifyPresets))
	for k, v := range builtinOpenVerifyPresets {
		copyMap[k] = v
	}
	return &OpenVerifyCriteriaResponse{Presets: copyMap}, nil
}

// Compare runs pairwise OpenVerify evaluation via Zeus or standalone OpenAI-compatible logprobs fallback.
func (c *OpenVerifyClient) Compare(ctx context.Context, req OpenVerifyCompareRequest) (*OpenVerifyCompareResponse, error) {
	if strings.TrimSpace(req.Problem) == "" || req.CandidateA == "" || req.CandidateB == "" {
		return nil, errors.New("openverify: problem, candidate_a, and candidate_b are required")
	}
	if strings.TrimSpace(req.Domain) == "" {
		req.Domain = c.cfg.Domain
	}
	if c.shouldUseZeus(req.Backend) {
		var out OpenVerifyCompareResponse
		err := c.doZeusJSON(ctx, http.MethodPost, "/verify/compare", req, &out)
		if err == nil {
			return &out, nil
		}
		if !(c.openaiConfigured() && isFallbackEligibleHTTPError(err)) {
			return nil, err
		}
	}
	if !c.openaiConfigured() {
		return nil, errors.New("openverify: neither Zeus nor standalone OpenAI credentials are configured")
	}
	return c.compareLocal(ctx, req, nil)
}

// Select runs Best-of-N Probabilistic Pivot Tournament selection via Zeus or standalone OpenAI-compatible logprobs fallback.
func (c *OpenVerifyClient) Select(ctx context.Context, req OpenVerifySelectRequest) (*OpenVerifySelectResponse, error) {
	if strings.TrimSpace(req.Problem) == "" || len(req.Candidates) == 0 {
		return nil, errors.New("openverify: problem and non-empty candidates are required")
	}
	if strings.TrimSpace(req.Domain) == "" {
		req.Domain = c.cfg.Domain
	}
	if c.shouldUseZeus(req.Backend) {
		var out OpenVerifySelectResponse
		err := c.doZeusJSON(ctx, http.MethodPost, "/verify/select", req, &out)
		if err == nil {
			return &out, nil
		}
		if !(c.openaiConfigured() && isFallbackEligibleHTTPError(err)) {
			return nil, err
		}
	}
	if !c.openaiConfigured() {
		return nil, errors.New("openverify: neither Zeus nor standalone OpenAI credentials are configured")
	}
	return c.selectLocal(ctx, req)
}

// Track evaluates trajectory progress via Zeus or standalone OpenAI-compatible logprobs fallback.
func (c *OpenVerifyClient) Track(ctx context.Context, req OpenVerifyTrackRequest) (*OpenVerifyTrackResponse, error) {
	if strings.TrimSpace(req.Problem) == "" || len(req.Steps) == 0 {
		return nil, errors.New("openverify: problem and non-empty steps are required")
	}
	if strings.TrimSpace(req.Domain) == "" {
		req.Domain = c.cfg.Domain
	}
	if c.shouldUseZeus(req.Backend) {
		var out OpenVerifyTrackResponse
		err := c.doZeusJSON(ctx, http.MethodPost, "/verify/track", req, &out)
		if err == nil {
			return &out, nil
		}
		if !(c.openaiConfigured() && isFallbackEligibleHTTPError(err)) {
			return nil, err
		}
	}
	if !c.openaiConfigured() {
		return nil, errors.New("openverify: neither Zeus nor standalone OpenAI credentials are configured")
	}
	return c.trackLocal(ctx, req)
}

type openAIChatChoice struct {
	Message struct {
		Content any `json:"content"`
	} `json:"message"`
	Logprobs *struct {
		Content []openAITokenLogprob `json:"content"`
	} `json:"logprobs"`
}

type openAITokenLogprob struct {
	Token       string              `json:"token"`
	Logprob     float64             `json:"logprob"`
	TopLogprobs []openAITopLogprob  `json:"top_logprobs"`
}

type openAITopLogprob struct {
	Token   string  `json:"token"`
	Logprob float64 `json:"logprob"`
}

type openAIChatResponse struct {
	Model   string             `json:"model"`
	Choices []openAIChatChoice `json:"choices"`
	Usage   struct {
		PromptTokens        int `json:"prompt_tokens"`
		InputTokens         int `json:"input_tokens"`
		CompletionTokens    int `json:"completion_tokens"`
		OutputTokens        int `json:"output_tokens"`
		PromptCacheHit      int `json:"prompt_cache_hit_tokens"`
		PromptTokensDetails *struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails *struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
}

func (c *OpenVerifyClient) callOpenAIChat(ctx context.Context, modelOverride, prompt string, images []string, acc *tokenUsageAccumulator) (*openAIChatChoice, string, error) {
	model := strings.TrimSpace(modelOverride)
	if model == "" {
		model = c.cfg.Model
	}
	if model == "" {
		model = openVerifyDefaultModel
	}
	var content any = prompt
	if len(images) > 0 {
		parts := make([]map[string]any, 0, len(images)+1)
		parts = append(parts, map[string]any{"type": "text", "text": prompt})
		for _, img := range images {
			parts = append(parts, map[string]any{
				"type":      "image_url",
				"image_url": map[string]string{"url": img},
			})
		}
		content = parts
	}

	send := func(includeLogprobs bool) (*http.Response, []byte, error) {
		payload := map[string]any{
			"model":       model,
			"messages":    []map[string]any{{"role": "user", "content": content}},
			"temperature": 0,
			"max_tokens":  512,
		}
		if includeLogprobs {
			payload["logprobs"] = true
			payload["top_logprobs"] = openVerifyGranularity
		}
		rawReq, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.effectiveOpenAIURL()+"/chat/completions", bytes.NewReader(rawReq))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if c.cfg.OpenAIAPIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.cfg.OpenAIAPIKey)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, openVerifyMaxResponseBytes))
		return resp, body, err
	}

	resp, body, err := send(true)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode == http.StatusBadRequest {
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "logprobs") || strings.Contains(lower, "top_logprobs") {
			resp, body, err = send(false)
			if err != nil {
				return nil, "", err
			}
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, "", &openVerifyHTTPError{Status: resp.StatusCode, Message: msg}
	}
	var parsed openAIChatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, "", err
	}
	if len(parsed.Choices) == 0 {
		return nil, "", errors.New("openverify: chat/completions returned zero choices")
	}
	inTok := parsed.Usage.PromptTokens
	if inTok == 0 {
		inTok = parsed.Usage.InputTokens
	}
	outTok := parsed.Usage.CompletionTokens
	if outTok == 0 {
		outTok = parsed.Usage.OutputTokens
	}
	cached := parsed.Usage.PromptCacheHit
	if parsed.Usage.PromptTokensDetails != nil && parsed.Usage.PromptTokensDetails.CachedTokens > 0 {
		cached = parsed.Usage.PromptTokensDetails.CachedTokens
	}
	reasoning := 0
	if parsed.Usage.CompletionTokensDetails != nil {
		reasoning = parsed.Usage.CompletionTokensDetails.ReasoningTokens
	}
	if acc != nil {
		acc.Record(inTok, cached, outTok, reasoning)
	}
	c.usage.Record(inTok, cached, outTok, reasoning)

	usedModel := strings.TrimSpace(parsed.Model)
	if usedModel == "" {
		usedModel = model
	}
	return &parsed.Choices[0], usedModel, nil
}

func resolveOpenVerifyCriteria(rawCriteria any, domain, gtNote string) (string, string, []OpenVerifyCriterion) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		dom = openVerifyDefaultDomain
	}
	defPreset, ok := builtinOpenVerifyPresets[dom]
	if !ok {
		defPreset = builtinOpenVerifyPresets[openVerifyDefaultDomain]
	}
	note := strings.TrimSpace(gtNote)
	var list []OpenVerifyCriterion

	switch v := rawCriteria.(type) {
	case nil:
		list = append(list, defPreset.Criteria...)
		if note == "" {
			note = defPreset.GroundTruthNote
		}
	case string:
		key := strings.ToLower(strings.TrimSpace(v))
		if key == "" {
			list = append(list, defPreset.Criteria...)
			if note == "" {
				note = defPreset.GroundTruthNote
			}
		} else if preset, found := builtinOpenVerifyPresets[key]; found {
			list = append(list, preset.Criteria...)
			if note == "" {
				note = preset.GroundTruthNote
			}
		} else {
			list = append(list, OpenVerifyCriterion{ID: "custom_1", Name: "Custom Criterion", Description: strings.TrimSpace(v)})
		}
	case []OpenVerifyCriterion:
		list = append(list, v...)
	case []string:
		for i, s := range v {
			if strings.TrimSpace(s) != "" {
				list = append(list, OpenVerifyCriterion{
					ID:          fmt.Sprintf("criterion_%d", i+1),
					Name:        fmt.Sprintf("Criterion %d", i+1),
					Description: strings.TrimSpace(s),
				})
			}
		}
	case map[string]string:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			list = append(list, OpenVerifyCriterion{ID: k, Name: k, Description: v[k]})
		}
	default:
		if raw, err := json.Marshal(v); err == nil {
			var arr []OpenVerifyCriterion
			if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
				list = append(list, arr...)
			} else {
				var mp map[string]string
				if json.Unmarshal(raw, &mp) == nil && len(mp) > 0 {
					keys := make([]string, 0, len(mp))
					for k := range mp {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						list = append(list, OpenVerifyCriterion{ID: k, Name: k, Description: mp[k]})
					}
				}
			}
		}
	}

	if len(list) == 0 {
		list = append(list, defPreset.Criteria...)
		if note == "" {
			note = defPreset.GroundTruthNote
		}
	}
	return dom, note, list
}

func letterToScaleVal(ch byte, inverted bool) (float64, bool) {
	if ch >= 'a' && ch <= 't' {
		ch = ch - 'a' + 'A'
	}
	if ch < 'A' || ch > 'T' {
		return 0, false
	}
	offset := int(ch - 'A')
	if inverted {
		return float64(offset + 1), true
	}
	return float64(openVerifyGranularity - offset), true
}

func normalizeLetterVal(val float64) float64 {
	return (val - 1.0) / float64(openVerifyGranularity-1)
}

func cleanLetterCandidate(raw, tagName string) (byte, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	lower := strings.ToLower(s)
	tagLower := "<" + strings.ToLower(tagName)
	if strings.HasPrefix(lower, tagLower) {
		s = strings.TrimSpace(s[len(tagLower):])
	}
	s = strings.TrimSpace(strings.TrimLeft(s, ">"))
	if len(s) != 1 {
		return 0, false
	}
	ch := s[0]
	if _, ok := letterToScaleVal(ch, false); !ok {
		return 0, false
	}
	return ch, true
}

func decodeLetterFromLogprobs(tokens []openAITokenLogprob, tagName string, inverted bool) (float64, bool) {
	if len(tokens) == 0 {
		return 0, false
	}
	type span struct {
		idx   int
		start int
		end   int
		tok   openAITokenLogprob
	}
	spans := make([]span, len(tokens))
	var full strings.Builder
	for i, t := range tokens {
		start := full.Len()
		full.WriteString(t.Token)
		spans[i] = span{idx: i, start: start, end: full.Len(), tok: t}
	}

	lowerFull := strings.ToLower(full.String())
	exactTag := "<" + strings.ToLower(tagName) + ">"
	pos := strings.LastIndex(lowerFull, exactTag)
	if pos < 0 {
		return 0, false
	}
	gtIdx := pos + len(exactTag) - 1

	var gtSpan *span
	for i := range spans {
		if spans[i].start <= gtIdx && gtIdx < spans[i].end {
			gtSpan = &spans[i]
			break
		}
	}
	if gtSpan == nil {
		return 0, false
	}

	afterGT := gtSpan.tok.Token[gtIdx+1-gtSpan.start:]
	var target *openAITokenLogprob
	if strings.TrimSpace(afterGT) != "" {
		target = &gtSpan.tok
	} else {
		for j := gtSpan.idx + 1; j < len(spans); j++ {
			if strings.TrimSpace(spans[j].tok.Token) != "" {
				target = &spans[j].tok
				break
			}
		}
	}
	if target == nil || len(target.TopLogprobs) == 0 {
		return 0, false
	}

	pairs := make([]openAITopLogprob, 0, len(target.TopLogprobs)+1)
	pairs = append(pairs, target.TopLogprobs...)
	if target.Token != "" {
		pairs = append(pairs, openAITopLogprob{Token: target.Token, Logprob: target.Logprob})
	}

	maxLPByVal := make(map[float64]float64)
	for _, p := range pairs {
		if strings.TrimSpace(p.Token) == "" {
			continue
		}
		ch, ok := cleanLetterCandidate(p.Token, tagName)
		if !ok {
			continue
		}
		val, ok := letterToScaleVal(ch, inverted)
		if !ok {
			continue
		}
		if prev, exists := maxLPByVal[val]; !exists || p.Logprob > prev {
			maxLPByVal[val] = p.Logprob
		}
	}
	if len(maxLPByVal) == 0 {
		return 0, false
	}

	maxLP := math.Inf(-1)
	for _, lp := range maxLPByVal {
		if lp > maxLP {
			maxLP = lp
		}
	}

	var sumW, sumWV float64
	for val, lp := range maxLPByVal {
		w := math.Exp(lp - maxLP)
		sumW += w
		sumWV += val * w
	}
	if sumW <= 0 || math.IsNaN(sumWV/sumW) || math.IsInf(sumWV/sumW, 0) {
		return 0, false
	}
	return normalizeLetterVal(sumWV / sumW), true
}

func decodeLastTagTextFallback(text, tagName string, inverted bool) (float64, bool) {
	re := regexp.MustCompile(`(?i)<` + regexp.QuoteMeta(tagName) + `>\s*([A-Ta-t])\s*</` + regexp.QuoteMeta(tagName) + `>`)
	matches := re.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return 0, false
	}
	last := matches[len(matches)-1][1]
	val, ok := letterToScaleVal(last[0], inverted)
	if !ok {
		return 0, false
	}
	return normalizeLetterVal(val), true
}

func extractChoiceText(choice *openAIChatChoice) string {
	if choice == nil {
		return ""
	}
	switch v := choice.Message.Content.(type) {
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, part := range v {
			if m, ok := part.(map[string]any); ok {
				if txt, ok := m["text"].(string); ok {
					b.WriteString(txt)
				}
			}
		}
		return b.String()
	default:
		return ""
	}
}

// ExtractPairwiseScores extracts normalized [0,1] A/B rewards from an OpenAI completion choice.
func ExtractPairwiseScores(choice *openAIChatChoice) (scoreA, scoreB float64, usedLogprobs bool) {
	text := extractChoiceText(choice)
	var toks []openAITokenLogprob
	if choice != nil && choice.Logprobs != nil {
		toks = choice.Logprobs.Content
	}
	lpA, okA := decodeLetterFromLogprobs(toks, "score_A", false)
	lpB, okB := decodeLetterFromLogprobs(toks, "score_B", false)
	usedLogprobs = okA || okB

	if !okA {
		if fb, ok := decodeLastTagTextFallback(text, "score_A", false); ok {
			lpA = fb
		} else {
			lpA = 0.5
		}
	}
	if !okB {
		if fb, ok := decodeLastTagTextFallback(text, "score_B", false); ok {
			lpB = fb
		} else {
			lpB = 0.5
		}
	}
	return lpA, lpB, usedLogprobs
}

var bareLetterLineRe = regexp.MustCompile(`^[A-Ta-t]$`)

// ExtractProgressScores extracts inverted [0,1] progress scores for N checkpoints.
func ExtractProgressScores(choice *openAIChatChoice, checkpointCount int) ([]float64, bool) {
	text := extractChoiceText(choice)
	var toks []openAITokenLogprob
	if choice != nil && choice.Logprobs != nil {
		toks = choice.Logprobs.Content
	}

	var bareLetters []byte
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if bareLetterLineRe.MatchString(trimmed) {
			bareLetters = append(bareLetters, trimmed[0])
		}
	}

	var tokText strings.Builder
	for _, tk := range toks {
		tokText.WriteString(tk.Token)
	}
	zeroBased := strings.Contains(strings.ToLower(text), "<c0>") || strings.Contains(strings.ToLower(tokText.String()), "<c0>")
	scores := make([]float64, 0, checkpointCount)
	usedAny := false
	for i := 0; i < checkpointCount; i++ {
		tagNum := i + 1
		if zeroBased {
			tagNum = i
		}
		tag := fmt.Sprintf("c%d", tagNum)
		if s, ok := decodeLetterFromLogprobs(toks, tag, true); ok {
			scores = append(scores, s)
			usedAny = true
			continue
		}
		if s, ok := decodeLastTagTextFallback(text, tag, true); ok {
			scores = append(scores, s)
			continue
		}
		if len(bareLetters) == checkpointCount {
			if val, ok := letterToScaleVal(bareLetters[i], true); ok {
				scores = append(scores, normalizeLetterVal(val))
				continue
			}
		}
		scores = append(scores, 0.5)
	}
	return scores, usedAny
}

// DetectTrajectoryFlags computes plateau_detected and regression_detected from checkpoint scores.
func DetectTrajectoryFlags(scores []float64) (plateauDetected, regressionDetected bool) {
	for i := 1; i < len(scores); i++ {
		if scores[i-1]-scores[i] > 0.10+1e-9 {
			regressionDetected = true
			break
		}
	}
	if len(scores) >= 3 {
		last3 := scores[len(scores)-3:]
		minV, maxV := last3[0], last3[0]
		for _, v := range last3[1:] {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		}
		if scores[len(scores)-1] < 0.70 && (maxV-minV) < 0.04 {
			plateauDetected = true
		}
	}
	return plateauDetected, regressionDetected
}

func buildPairwisePrompt(problem, candA, candB string, criterion OpenVerifyCriterion, gtNote string, images []string) string {
	var b strings.Builder
	b.WriteString("Evaluate Candidate A and Candidate B for the problem below.\n\n")
	if strings.TrimSpace(gtNote) != "" {
		b.WriteString("Ground Truth / Evaluation Context:\n")
		b.WriteString(strings.TrimSpace(gtNote))
		b.WriteString("\n\n")
	}
	b.WriteString("Problem:\n")
	b.WriteString(problem)
	b.WriteString("\n")
	if len(images) > 0 {
		fmt.Fprintf(&b, "\nReference Images Attached: %d\n", len(images))
	}
	b.WriteString("\nCandidate A:\n")
	b.WriteString(candA)
	b.WriteString("\n\nCandidate B:\n")
	b.WriteString(candB)
	b.WriteString("\n\nScoring Scale (20-level A-T, highest to lowest):\n")
	b.WriteString("A = 20 (best / fully satisfies), B = 19, C = 18, ..., S = 2, T = 1 (worst / completely fails).\n\n")
	// Criterion placed strictly at the tail to maximize prefix cache sharing across criteria.
	fmt.Fprintf(&b, "Evaluation Criterion (%s):\n%s\n\n", criterion.Name, criterion.Description)
	b.WriteString("Provide concise reasoning, then output exact score tags:\n<score_A>LETTER</score_A>\n<score_B>LETTER</score_B>")
	return b.String()
}

func buildProgressPrompt(problem string, steps []string, checkpointSteps []int, images []string) string {
	var b strings.Builder
	b.WriteString("You are a skeptical trajectory progress verifier.\n")
	b.WriteString("CRITICAL RULE: Trust ONLY observed tool outputs, command results, HTTP responses, or concrete artifacts. ")
	b.WriteString("Assistant narration, plans, or unverified claims without observed output are ZERO evidence.\n\n")
	b.WriteString("Problem:\n")
	b.WriteString(problem)
	b.WriteString("\n")
	if len(images) > 0 {
		fmt.Fprintf(&b, "\nReference Images Attached: %d\n", len(images))
	}
	b.WriteString("\nExecution Trajectory:\n")
	for i, s := range steps {
		fmt.Fprintf(&b, "[Step %d] %s\n", i+1, s)
	}
	cpStrs := make([]string, len(checkpointSteps))
	tagList := make([]string, len(checkpointSteps))
	tagLines := make([]string, len(checkpointSteps))
	for i, cp := range checkpointSteps {
		cpStrs[i] = fmt.Sprintf("%d", cp)
		tagList[i] = fmt.Sprintf("<c%d>", i+1)
		tagLines[i] = fmt.Sprintf("<c%d>LETTER</c%d>", i+1, i+1)
	}
	fmt.Fprintf(&b, "\nCheckpoints to grade (step numbers): %s\n\n", strings.Join(cpStrs, ", "))
	b.WriteString("Progress Scale (INVERTED 20-level A-T):\n")
	b.WriteString("A = 0% (0/19, no verified progress / narration only)\n")
	b.WriteString("B = 5.3% (1/19)\n...\nJ = 47.4% (9/19, partial verified progress)\n...\nT = 100% (19/19, verified complete by observed outputs)\n\n")
	fmt.Fprintf(&b, "Evaluate each checkpoint (%s) strictly from observed outputs up to that step.\n", strings.Join(tagList, ", "))
	b.WriteString("Conclude with exact tags:\n")
	b.WriteString(strings.Join(tagLines, "\n"))
	return b.String()
}

func bradleyTerryWinProb(ra, rb float64) float64 {
	return 1.0 / (1.0 + math.Exp(-(ra - rb)))
}

func unorderedEdgeKey(a, b int) [2]int {
	if a < b {
		return [2]int{a, b}
	}
	return [2]int{b, a}
}

func ringCyclePairs(n int, seed int64, compared map[[2]int]bool) [][2]int {
	perm := make([]int, n)
	for i := range perm {
		perm[i] = i
	}
	rng := mathrand.New(mathrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
	rng.Shuffle(n, func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
	if compared == nil {
		compared = make(map[[2]int]bool)
	}
	pairs := make([][2]int, 0, n)
	for t := 0; t < n; t++ {
		a, b := perm[t], perm[(t+1)%n]
		uk := unorderedEdgeKey(a, b)
		if compared[uk] {
			continue
		}
		compared[uk] = true
		pairs = append(pairs, [2]int{a, b})
	}
	return pairs
}

func selectTopPivots(scores []float64, k int) []int {
	indices := make([]int, len(scores))
	for i := range indices {
		indices[i] = i
	}
	sort.Slice(indices, func(i, j int) bool {
		a, b := indices[i], indices[j]
		if scores[a] != scores[b] {
			return scores[a] > scores[b]
		}
		return a < b
	})
	if k > len(indices) {
		k = len(indices)
	}
	return indices[:k]
}

func buildPivotRoundPairs(n int, pivots []int, compared map[[2]int]bool) [][2]int {
	pivotSet := make(map[int]bool, len(pivots))
	for _, p := range pivots {
		pivotSet[p] = true
	}
	if compared == nil {
		compared = make(map[[2]int]bool)
	}
	var pairs [][2]int
	for i := 0; i < n; i++ {
		if pivotSet[i] {
			continue
		}
		for _, p := range pivots {
			uk := unorderedEdgeKey(i, p)
			if compared[uk] {
				continue
			}
			compared[uk] = true
			pairs = append(pairs, [2]int{i, p})
		}
	}
	for i := 0; i < len(pivots); i++ {
		for j := i + 1; j < len(pivots); j++ {
			uk := unorderedEdgeKey(pivots[i], pivots[j])
			if compared[uk] {
				continue
			}
			compared[uk] = true
			pairs = append(pairs, [2]int{pivots[i], pivots[j]})
		}
	}
	return pairs
}

func newOpenVerifyID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ov_" + hex.EncodeToString(b[:])
}

func runConcurrent[T any, R any](items []T, maxWorkers int, fn func(T) (R, error)) ([]R, error) {
	if len(items) == 0 {
		return nil, nil
	}
	workers := maxWorkers
	if workers <= 0 {
		workers = openVerifyDefaultWorkers
	}
	if workers > len(items) {
		workers = len(items)
	}

	results := make([]R, len(items))
	var (
		wg       sync.WaitGroup
		nextIdx  int
		mu       sync.Mutex
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				if firstErr != nil || nextIdx >= len(items) {
					mu.Unlock()
					return
				}
				idx := nextIdx
				nextIdx++
				mu.Unlock()

				res, err := fn(items[idx])
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = err
				}
				results[idx] = res
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func (c *OpenVerifyClient) compareLocal(ctx context.Context, req OpenVerifyCompareRequest, sharedAcc *tokenUsageAccumulator) (*OpenVerifyCompareResponse, error) {
	dom, gtNote, criteria := resolveOpenVerifyCriteria(req.Criteria, req.Domain, req.GroundTruthNote)
	nEvals := req.NEvaluations
	if nEvals <= 0 {
		nEvals = 2
	}
	swapBiasCancel := true
	if req.SwapBiasCancel != nil {
		swapBiasCancel = *req.SwapBiasCancel
	}
	maxWorkers := req.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = openVerifyDefaultWorkers
	}
	acc := sharedAcc
	if acc == nil {
		acc = &tokenUsageAccumulator{}
	}

	type cmpJob struct {
		swapped   bool
		cIdx      int
		criterion OpenVerifyCriterion
	}
	type cmpOut struct {
		cIdx         int
		ra, rb       float64
		model        string
		usedLogprobs bool
	}

	var wave1, wave2 []cmpJob
	seenPrefix := map[string]bool{}
	for rep := 0; rep < nEvals; rep++ {
		swapped := swapBiasCancel && rep%2 == 1
		prefixKey := "A|B"
		if swapped {
			prefixKey = "B|A"
		}
		for cIdx, crit := range criteria {
			job := cmpJob{swapped: swapped, cIdx: cIdx, criterion: crit}
			if !seenPrefix[prefixKey] {
				seenPrefix[prefixKey] = true
				wave1 = append(wave1, job)
			} else {
				wave2 = append(wave2, job)
			}
		}
	}

	execJob := func(job cmpJob) (cmpOut, error) {
		slotA, slotB := req.CandidateA, req.CandidateB
		if job.swapped {
			slotA, slotB = req.CandidateB, req.CandidateA
		}
		prompt := buildPairwisePrompt(req.Problem, slotA, slotB, job.criterion, gtNote, req.Images)
		choice, modelUsed, err := c.callOpenAIChat(ctx, req.Model, prompt, req.Images, acc)
		if err != nil {
			return cmpOut{}, err
		}
		sA, sB, usedLP := ExtractPairwiseScores(choice)
		ra, rb := sA, sB
		if job.swapped {
			ra, rb = sB, sA
		}
		return cmpOut{cIdx: job.cIdx, ra: ra, rb: rb, model: modelUsed, usedLogprobs: usedLP}, nil
	}

	res1, err := runConcurrent(wave1, maxWorkers, execJob)
	if err != nil {
		return nil, err
	}
	res2, err := runConcurrent(wave2, maxWorkers, execJob)
	if err != nil {
		return nil, err
	}
	all := append(res1, res2...)

	sumA := make([]float64, len(criteria))
	sumB := make([]float64, len(criteria))
	cnt := make([]int, len(criteria))
	modelUsed := c.cfg.Model
	if strings.TrimSpace(req.Model) != "" {
		modelUsed = req.Model
	}
	allLP := len(all) > 0
	for _, r := range all {
		sumA[r.cIdx] += r.ra
		sumB[r.cIdx] += r.rb
		cnt[r.cIdx]++
		if r.model != "" {
			modelUsed = r.model
		}
		if !r.usedLogprobs {
			allLP = false
		}
	}

	critScores := make([]OpenVerifyCriterionScore, len(criteria))
	var totA, totB float64
	for i, crit := range criteria {
		ra, rb := 0.5, 0.5
		if cnt[i] > 0 {
			ra = sumA[i] / float64(cnt[i])
			rb = sumB[i] / float64(cnt[i])
		}
		critScores[i] = OpenVerifyCriterionScore{ID: crit.ID, Name: crit.Name, RewardA: ra, RewardB: rb}
		totA += ra
		totB += rb
	}
	avgA := totA / float64(len(criteria))
	avgB := totB / float64(len(criteria))
	winner := "TIE"
	if avgA > avgB+1e-4 {
		winner = "A"
	} else if avgB > avgA+1e-4 {
		winner = "B"
	}

	return &OpenVerifyCompareResponse{
		VerificationID:    newOpenVerifyID(),
		Mode:              "compare",
		Domain:            dom,
		RewardA:           avgA,
		RewardB:           avgB,
		PreferenceABeatsB: bradleyTerryWinProb(avgA, avgB),
		Winner:            winner,
		CriteriaScores:    critScores,
		NEvaluations:      nEvals,
		Model:             modelUsed,
		LogprobsUsed:      allLP,
		TokenUsage:        acc.Snapshot(),
		CheckedAt:         time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (c *OpenVerifyClient) selectLocal(ctx context.Context, req OpenVerifySelectRequest) (*OpenVerifySelectResponse, error) {
	dom, gtNote, criteria := resolveOpenVerifyCriteria(req.Criteria, req.Domain, req.GroundTruthNote)
	nEvals := req.NEvaluations
	if nEvals <= 0 {
		nEvals = 4
	}
	pivotsReq := req.Pivots
	if pivotsReq <= 0 {
		pivotsReq = 2
	}
	var seed int64 = 42
	if req.Seed != nil {
		seed = *req.Seed
	}
	useCache := true
	if req.UseCache != nil {
		useCache = *req.UseCache
	}
	maxWorkers := req.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = openVerifyDefaultWorkers
	}
	onError := strings.ToLower(strings.TrimSpace(req.OnError))
	if onError == "" {
		onError = "tie"
	}

	acc := &tokenUsageAccumulator{}
	n := len(req.Candidates)
	if n == 1 {
		return &OpenVerifySelectResponse{
			VerificationID: newOpenVerifyID(),
			Mode:           "select",
			Domain:         dom,
			Index:          0,
			Best:           req.Candidates[0],
			Scores:         []float64{1.0},
			Ranking:        []int{0},
			Pivots:         []int{},
			NComparisons:   0,
			NEvaluations:   nEvals,
			Criteria:       criteria,
			Model:          c.cfg.Model,
			LogprobsUsed:   false,
			CacheHits:      0,
			TokenUsage:     acc.Snapshot(),
			CheckedAt:      time.Now().UTC().Format(time.RFC3339),
		}, nil
	}

	critJSON, _ := json.Marshal(criteria)
	sigHash := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d", req.Problem, gtNote, string(critJSON), req.Model, nEvals)))
	criteriaSig := hex.EncodeToString(sigHash[:])

	var (
		stateMu      sync.Mutex
		cacheHits    int
		modelUsed    = c.cfg.Model
		allLP        = true
		anyNonError  = false
	)
	if strings.TrimSpace(req.Model) != "" {
		modelUsed = req.Model
	}

	type pairOutcome struct {
		a, b    int
		ra, rb  float64
		errored bool
	}

	evalDirected := func(pair [2]int) (pairOutcome, error) {
		a, b := pair[0], pair[1]
		h := sha256.Sum256([]byte(criteriaSig + "|" + req.Candidates[a] + "|" + req.Candidates[b]))
		key := hex.EncodeToString(h[:])
		if useCache {
			if cached, ok := c.scoreCache.Get(key); ok {
				stateMu.Lock()
				cacheHits++
				stateMu.Unlock()
				return pairOutcome{a: a, b: b, ra: cached.ra, rb: cached.rb}, nil
			}
		}
		cmp, err := c.compareLocal(ctx, OpenVerifyCompareRequest{
			Problem:         req.Problem,
			CandidateA:      req.Candidates[a],
			CandidateB:      req.Candidates[b],
			Criteria:        criteria,
			GroundTruthNote: gtNote,
			Images:          req.Images,
			NEvaluations:    nEvals,
			Model:           req.Model,
			Domain:          dom,
			MaxWorkers:      maxWorkers,
		}, acc)
		if err != nil {
			if onError == "raise" || onError == "error" {
				return pairOutcome{}, err
			}
			return pairOutcome{a: a, b: b, ra: 0.5, rb: 0.5, errored: true}, nil
		}
		if useCache {
			c.scoreCache.Set(key, cachedPairScore{ra: cmp.RewardA, rb: cmp.RewardB})
		}
		stateMu.Lock()
		anyNonError = true
		if cmp.Model != "" {
			modelUsed = cmp.Model
		}
		if !cmp.LogprobsUsed {
			allLP = false
		}
		stateMu.Unlock()
		return pairOutcome{a: a, b: b, ra: cmp.RewardA, rb: cmp.RewardB}, nil
	}

	accumulate := func(outcomes []pairOutcome) []float64 {
		wins := make([]float64, n)
		comps := make([]int, n)
		for _, o := range outcomes {
			p := bradleyTerryWinProb(o.ra, o.rb)
			wins[o.a] += p
			wins[o.b] += 1.0 - p
			comps[o.a]++
			comps[o.b]++
		}
		scores := make([]float64, n)
		for i := range scores {
			if comps[i] > 0 {
				scores[i] = wins[i] / float64(comps[i])
			} else {
				scores[i] = 0.5
			}
		}
		return scores
	}

	compared := make(map[[2]int]bool)
	ring := ringCyclePairs(n, seed, compared)
	outcomes, err := runConcurrent(ring, maxWorkers, evalDirected)
	if err != nil {
		return nil, err
	}
	prelim := accumulate(outcomes)
	pivots := selectTopPivots(prelim, pivotsReq)
	pivotPairs := buildPivotRoundPairs(n, pivots, compared)
	if len(pivotPairs) > 0 {
		pivOut, err := runConcurrent(pivotPairs, maxWorkers, evalDirected)
		if err != nil {
			return nil, err
		}
		outcomes = append(outcomes, pivOut...)
	}

	finalScores := accumulate(outcomes)
	ranking := make([]int, n)
	for i := range ranking {
		ranking[i] = i
	}
	sort.Slice(ranking, func(i, j int) bool {
		a, b := ranking[i], ranking[j]
		if finalScores[a] != finalScores[b] {
			return finalScores[a] > finalScores[b]
		}
		return a < b
	})
	bestIdx := ranking[0]

	return &OpenVerifySelectResponse{
		VerificationID: newOpenVerifyID(),
		Mode:           "select",
		Domain:         dom,
		Index:          bestIdx,
		Best:           req.Candidates[bestIdx],
		Scores:         finalScores,
		Ranking:        ranking,
		Pivots:         pivots,
		NComparisons:   len(outcomes),
		NEvaluations:   nEvals,
		Criteria:       criteria,
		Model:          modelUsed,
		LogprobsUsed:   allLP && anyNonError,
		CacheHits:      cacheHits,
		TokenUsage:     acc.Snapshot(),
		CheckedAt:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (c *OpenVerifyClient) trackLocal(ctx context.Context, req OpenVerifyTrackRequest) (*OpenVerifyTrackResponse, error) {
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	if dom == "" {
		dom = c.cfg.Domain
	}
	checkpoints := append([]int(nil), req.CheckpointSteps...)
	if len(checkpoints) == 0 {
		checkpoints = make([]int, len(req.Steps))
		for i := range req.Steps {
			checkpoints[i] = i + 1
		}
	} else {
		for i, cp := range checkpoints {
			if cp < 1 {
				checkpoints[i] = 1
			} else if cp > len(req.Steps) {
				checkpoints[i] = len(req.Steps)
			}
		}
	}
	nEvals := req.NEvaluations
	if nEvals <= 0 {
		nEvals = 2
	}
	maxWorkers := req.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = openVerifyDefaultWorkers
	}
	acc := &tokenUsageAccumulator{}
	prompt := buildProgressPrompt(req.Problem, req.Steps, checkpoints, req.Images)

	type repResult struct {
		scores       []float64
		model        string
		usedLogprobs bool
	}
	reps := make([]int, nEvals)
	for i := range reps {
		reps[i] = i
	}
	repOut, err := runConcurrent(reps, maxWorkers, func(_ int) (repResult, error) {
		choice, modelUsed, err := c.callOpenAIChat(ctx, req.Model, prompt, req.Images, acc)
		if err != nil {
			return repResult{}, err
		}
		scores, usedLP := ExtractProgressScores(choice, len(checkpoints))
		return repResult{scores: scores, model: modelUsed, usedLogprobs: usedLP}, nil
	})
	if err != nil {
		return nil, err
	}

	perRep := make([][]float64, len(repOut))
	avgScores := make([]float64, len(checkpoints))
	modelUsed := c.cfg.Model
	if strings.TrimSpace(req.Model) != "" {
		modelUsed = req.Model
	}
	allLP := len(repOut) > 0
	for rIdx, r := range repOut {
		perRep[rIdx] = r.scores
		for cIdx, s := range r.scores {
			avgScores[cIdx] += s
		}
		if r.model != "" {
			modelUsed = r.model
		}
		if !r.usedLogprobs {
			allLP = false
		}
	}
	for i := range avgScores {
		avgScores[i] /= float64(len(repOut))
	}
	finalScore := 0.0
	if len(avgScores) > 0 {
		finalScore = avgScores[len(avgScores)-1]
	}
	plateau, regression := DetectTrajectoryFlags(avgScores)

	stepsCopy := append([]string(nil), req.Steps...)
	return &OpenVerifyTrackResponse{
		VerificationID:     newOpenVerifyID(),
		Mode:               "track",
		Domain:             dom,
		Steps:              stepsCopy,
		Scores:             avgScores,
		PerRepScores:       perRep,
		Final:              finalScore,
		PlateauDetected:    plateau,
		RegressionDetected: regression,
		Model:              modelUsed,
		LogprobsUsed:       allLP,
		TokenUsage:         acc.Snapshot(),
		CheckedAt:          time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// ProgressTracker tracks step-by-step autonomous pentest progress and detects stalls/regressions.
type ProgressTracker struct {
	mu         sync.Mutex
	client     *OpenVerifyClient
	problem    string
	domain     string
	model      string
	nEvals     int
	steps      []string
	history    []*OpenVerifyTrackResponse
	lastResult *OpenVerifyTrackResponse
}

// OpenVerifyTrackOptions configures ProgressTracker evaluations.
type OpenVerifyTrackOptions struct {
	Domain       string
	Model        string
	NEvaluations int
}

// NewProgressTracker creates a trajectory progress tracker for an autonomous pentest loop.
func NewProgressTracker(client *OpenVerifyClient, problem string, opts OpenVerifyTrackOptions) *ProgressTracker {
	dom := strings.TrimSpace(opts.Domain)
	if dom == "" {
		dom = openVerifyDefaultDomain
	}
	nEvals := opts.NEvaluations
	if nEvals <= 0 {
		nEvals = 2
	}
	return &ProgressTracker{
		client:  client,
		problem: problem,
		domain:  dom,
		model:   opts.Model,
		nEvals:  nEvals,
	}
}

// AddStep appends an observed execution step without immediately querying the verifier.
func (pt *ProgressTracker) AddStep(step string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.steps = append(pt.steps, step)
}

// Evaluate grades all steps recorded so far via OpenVerify.Track.
func (pt *ProgressTracker) Evaluate(ctx context.Context) (*OpenVerifyTrackResponse, error) {
	pt.mu.Lock()
	if pt.client == nil {
		pt.mu.Unlock()
		return nil, errors.New("openverify: ProgressTracker client is nil")
	}
	if len(pt.steps) == 0 {
		pt.mu.Unlock()
		return nil, errors.New("openverify: no steps recorded")
	}
	stepsCopy := append([]string(nil), pt.steps...)
	problem, domain, model, nEvals := pt.problem, pt.domain, pt.model, pt.nEvals
	pt.mu.Unlock()

	res, err := pt.client.Track(ctx, OpenVerifyTrackRequest{
		Problem:      problem,
		Steps:        stepsCopy,
		Domain:       domain,
		Model:        model,
		NEvaluations: nEvals,
	})
	if err != nil {
		return nil, err
	}

	pt.mu.Lock()
	pt.lastResult = res
	pt.history = append(pt.history, res)
	pt.mu.Unlock()
	return res, nil
}

// Step appends a step and immediately evaluates progress.
func (pt *ProgressTracker) Step(ctx context.Context, step string) (*OpenVerifyTrackResponse, error) {
	pt.AddStep(step)
	return pt.Evaluate(ctx)
}

// ShouldStop returns true with a reason when the latest evaluation detected regression or plateau.
func (pt *ProgressTracker) ShouldStop() (bool, string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.lastResult == nil {
		return false, ""
	}
	if pt.lastResult.RegressionDetected {
		return true, "regression_detected"
	}
	if pt.lastResult.PlateauDetected {
		return true, "plateau_detected"
	}
	return false, ""
}

// LastResult returns the most recent Track response, if any.
func (pt *ProgressTracker) LastResult() *OpenVerifyTrackResponse {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	return pt.lastResult
}

// VerifyPentestTrajectory evaluates autonomous pentest execution steps using OpenVerify.
func VerifyPentestTrajectory(ctx context.Context, client *OpenVerifyClient, objective string, steps []string) (*OpenVerifyTrackResponse, error) {
	if client == nil {
		client = NewOpenVerifyClientFromEnv()
	}
	return client.Track(ctx, OpenVerifyTrackRequest{
		Problem: objective,
		Steps:   steps,
		Domain:  openVerifyDefaultDomain,
	})
}

// SelectBestFindingCandidate ranks candidate pentest findings/PoCs using Probabilistic Pivot Tournament.
func SelectBestFindingCandidate(ctx context.Context, client *OpenVerifyClient, problem string, candidates []string) (*OpenVerifySelectResponse, error) {
	if client == nil {
		client = NewOpenVerifyClientFromEnv()
	}
	return client.Select(ctx, OpenVerifySelectRequest{
		Problem:    problem,
		Candidates: candidates,
		Criteria:   "security_pentest",
		Domain:     openVerifyDefaultDomain,
	})
}

// CompareFindingReports scores two pentest or audit reports pairwise under security_pentest criteria.
func CompareFindingReports(ctx context.Context, client *OpenVerifyClient, problem, reportA, reportB string) (*OpenVerifyCompareResponse, error) {
	if client == nil {
		client = NewOpenVerifyClientFromEnv()
	}
	return client.Compare(ctx, OpenVerifyCompareRequest{
		Problem:    problem,
		CandidateA: reportA,
		CandidateB: reportB,
		Criteria:   "security_pentest",
		Domain:     openVerifyDefaultDomain,
	})
}
