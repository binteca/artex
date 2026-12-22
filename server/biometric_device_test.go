package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type memBiometricDeviceStore struct {
	mu      sync.Mutex
	devices map[string]db.BiometricDevice
}

func newMemBiometricDeviceStore() *memBiometricDeviceStore {
	return &memBiometricDeviceStore{devices: make(map[string]db.BiometricDevice)}
}

func (m *memBiometricDeviceStore) UpsertBiometricDevice(dev *db.BiometricDevice) (*db.BiometricDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	existing, exists := m.devices[dev.DeviceID]
	cp := *dev
	if exists {
		cp.ID = existing.ID
		cp.CreatedAt = existing.CreatedAt
	} else if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.LastUsedAt = &now
	cp.RevokedAt = nil
	m.devices[cp.DeviceID] = cp
	return &cp, nil
}

func (m *memBiometricDeviceStore) GetActiveBiometricDevice(deviceID string) (*db.BiometricDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok || d.RevokedAt != nil {
		return nil, nil
	}
	cp := d
	return &cp, nil
}

func (m *memBiometricDeviceStore) TouchBiometricDevice(deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok || d.RevokedAt != nil {
		return nil
	}
	now := time.Now().UTC()
	d.LastUsedAt = &now
	m.devices[deviceID] = d
	return nil
}

func (m *memBiometricDeviceStore) ListBiometricDevicesByUser(username string) ([]db.BiometricDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []db.BiometricDevice
	for _, d := range m.devices {
		if d.RevokedAt == nil && strings.EqualFold(d.Username, username) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memBiometricDeviceStore) RevokeBiometricDevice(deviceID, username string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok || d.RevokedAt != nil || !strings.EqualFold(d.Username, username) {
		return false, nil
	}
	now := time.Now().UTC()
	d.RevokedAt = &now
	m.devices[deviceID] = d
	return true, nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newBiometricTestServer(t *testing.T, nowFn func() time.Time) (*Server, http.Handler, string) {
	t.Helper()
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &Server{
		jwtKey:              []byte("0123456789abcdef0123456789abcdef"),
		sessions:            newMemSessions(),
		biometricDevices:    newMemBiometricDeviceStore(),
		biometricChallenges: newBiometricChallengeStore(nowFn),
		loginLimit:          newLoginLimiter(nowFn),
		trustedProxies:      []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), tok
}

func bioReq(method, target, host, origin, bearer, enrollTok string, body any) *http.Request {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, target, rdr)
	r.Host = host
	r.RemoteAddr = "127.0.0.1:43210"
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if enrollTok != "" {
		r.Header.Set(biometricTokenHeader, enrollTok)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func generateTestP256(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdhPub, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.StdEncoding.EncodeToString(spkiDER), base64.RawURLEncoding.EncodeToString(ecdhPub.Bytes())
}

func signP256DER(t *testing.T, priv *ecdsa.PrivateKey, rpID, deviceID, challenge string) string {
	t.Helper()
	digest := sha256.Sum256(biometricSignedMessage(rpID, deviceID, challenge))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func signP256RawP1363(t *testing.T, priv *ecdsa.PrivateKey, rpID, deviceID, challenge string) string {
	t.Helper()
	digest := sha256.Sum256(biometricSignedMessage(rpID, deviceID, challenge))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestBiometricDisabledWhenEnvUnsetOrInvalid(t *testing.T) {
	cases := []struct {
		name string
		val  string
	}{
		{"unset", ""},
		{"short hex", "deadbeef"},
		{"non-hex", strings.Repeat("z", 64)},
		{"mixed valid and invalid", sha256Hex("good-token") + ",not-valid-hex"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(biometricTokenEnvName, tc.val)
			_, h, _ := newBiometricTestServer(t, nil)

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("GET", "/api/auth/biometric/status", "artex.int", "", "", "", nil))
			if rec.Code != 200 {
				t.Fatalf("status = %d body=%s, want 200", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			var st struct {
				Enabled bool   `json:"enabled"`
				Mode    string `json:"mode"`
				RPID    string `json:"rp_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if st.Enabled || st.Mode != "device-key" || st.RPID != "artex.int" {
				t.Fatalf("unexpected status body: %+v", st)
			}

			for _, ep := range []struct {
				path string
				body map[string]any
			}{
				{"/api/auth/biometric/challenge", map[string]any{"device_id": "dev-1"}},
				{"/api/auth/biometric/enroll", map[string]any{"device_id": "dev-1"}},
				{"/api/auth/biometric/verify", map[string]any{"device_id": "dev-1"}},
			} {
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, bioReq("POST", ep.path, "artex.int", "", "", "tok", ep.body))
				if rec.Code != 404 {
					t.Errorf("%s when disabled: status=%d want 404 (body=%s)", ep.path, rec.Code, rec.Body.String())
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("%s Cache-Control = %q, want no-store", ep.path, got)
				}
			}
		})
	}
}

func TestBiometricEnrollVerifyRevokeLogoutFullFlow(t *testing.T) {
	const testToken = "synthetic-biometric-enroll-fixture-01"
	t.Setenv(biometricTokenEnvName, sha256Hex(testToken))

	modes := []struct {
		name      string
		useRawKey bool
		useP1363  bool
		platform  string
		rpID      string
		origin    string
	}{
		{"SPKI + ASN.1 DER (ios @ artex.int)", false, false, "ios", "artex.int", ""},
		{"Raw X9.62 65B + IEEE P1363 64B (macos @ tailscale)", true, true, "macos", "mzimacstudio.tailf9417e.ts.net", "https://mzimacstudio.tailf9417e.ts.net"},
		{"SPKI + IEEE P1363 64B (android @ localhost)", false, true, "android", "localhost", "http://localhost:8787"},
		{"Raw X9.62 65B + ASN.1 DER (desktop @ 127.0.0.1)", true, false, "desktop", "127.0.0.1", ""},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			_, h, adminTok := newBiometricTestServer(t, nil)
			priv, spkiB64, rawX962B64 := generateTestP256(t)
			pubStr := spkiB64
			if tc.useRawKey {
				pubStr = rawX962B64
			}
			sign := func(rpID, devID, ch string) string {
				if tc.useP1363 {
					return signP256RawP1363(t, priv, rpID, devID, ch)
				}
				return signP256DER(t, priv, rpID, devID, ch)
			}

			// 1. Status enabled=true.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("GET", "/api/auth/biometric/status", tc.rpID, tc.origin, "", "", nil))
			if rec.Code != 200 {
				t.Fatalf("status: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var st struct {
				Enabled bool   `json:"enabled"`
				Mode    string `json:"mode"`
				RPID    string `json:"rp_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if !st.Enabled || st.Mode != "device-key" || st.RPID != tc.rpID {
				t.Fatalf("unexpected status: %+v", st)
			}

			deviceID := "dev-" + tc.platform + "-01"

			// 2. Verify before enroll returns 404 ("device not enrolled").
			chID, ch := mustFetchChallenge(t, h, tc.rpID, tc.origin, deviceID)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", tc.rpID, tc.origin, "", "", map[string]any{
				"challenge_id": chID,
				"device_id":    deviceID,
				"signature":    sign(tc.rpID, deviceID, ch),
			}))
			if rec.Code != 404 || !strings.Contains(rec.Body.String(), "device not enrolled") {
				t.Fatalf("verify before enroll: code=%d body=%s, want 404 device not enrolled", rec.Code, rec.Body.String())
			}

			// 3. Challenge + enroll with valid token & keyproof -> 200 {token, username, device_id}.
			chID, ch = mustFetchChallenge(t, h, tc.rpID, tc.origin, deviceID)
			enrollBody := map[string]any{
				"challenge_id":    chID,
				"device_id":       deviceID,
				"device_label":    "Test " + tc.platform,
				"platform":        tc.platform,
				"public_key_spki": pubStr,
				"signature":       sign(tc.rpID, deviceID, ch),
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", tc.rpID, tc.origin, "", testToken, enrollBody))
			if rec.Code != 200 {
				t.Fatalf("enroll: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var authRes struct {
				Token    string `json:"token"`
				Username string `json:"username"`
				DeviceID string `json:"device_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &authRes); err != nil {
				t.Fatal(err)
			}
			if authRes.Token == "" || authRes.Username != artexUsername || authRes.DeviceID != deviceID {
				t.Fatalf("unexpected enroll response: %+v", authRes)
			}

			// 4. Replay of same challenge_id on enroll fails 401.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", tc.rpID, tc.origin, "", testToken, enrollBody))
			if rec.Code != 401 {
				t.Fatalf("replayed enroll challenge: code=%d want 401", rec.Code)
			}

			// 5. Issued JWT works on /api/me.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("GET", "/api/me", tc.rpID, tc.origin, authRes.Token, "", nil))
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"username":"ARTEX"`) {
				t.Fatalf("/api/me with enroll JWT: code=%d body=%s", rec.Code, rec.Body.String())
			}

			// 6. Fresh challenge -> verify WITHOUT enrollment token succeeds 200.
			chID, ch = mustFetchChallenge(t, h, tc.rpID, tc.origin, deviceID)
			verifyBody := map[string]any{
				"challenge_id": chID,
				"device_id":    deviceID,
				"signature":    sign(tc.rpID, deviceID, ch),
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", tc.rpID, tc.origin, "", "", verifyBody))
			if rec.Code != 200 {
				t.Fatalf("verify: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var verifyRes struct {
				Token    string `json:"token"`
				Username string `json:"username"`
				DeviceID string `json:"device_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &verifyRes); err != nil {
				t.Fatal(err)
			}
			if verifyRes.Token == "" || verifyRes.Username != artexUsername || verifyRes.DeviceID != deviceID {
				t.Fatalf("unexpected verify response: %+v", verifyRes)
			}

			// 7. Replay of verify challenge fails 401.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", tc.rpID, tc.origin, "", "", verifyBody))
			if rec.Code != 401 {
				t.Fatalf("replayed verify challenge: code=%d want 401", rec.Code)
			}

			// 8. GET /api/auth/biometric/devices lists device and never leaks public_key_spki.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("GET", "/api/auth/biometric/devices", tc.rpID, tc.origin, verifyRes.Token, "", nil))
			if rec.Code != 200 {
				t.Fatalf("list devices: code=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "public_key") {
				t.Fatalf("list devices leaked public key: %s", rec.Body.String())
			}
			var listRes struct {
				Devices []biometricDeviceMetadata `json:"devices"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
				t.Fatal(err)
			}
			if len(listRes.Devices) != 1 || listRes.Devices[0].DeviceID != deviceID || listRes.Devices[0].Platform != tc.platform {
				t.Fatalf("unexpected devices list: %+v", listRes.Devices)
			}

			// 9. Logout revokes issued JWT -> /api/me returns 401.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/logout", tc.rpID, tc.origin, verifyRes.Token, "", nil))
			if rec.Code != 204 {
				t.Fatalf("logout: code=%d want 204", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("GET", "/api/me", tc.rpID, tc.origin, verifyRes.Token, "", nil))
			if rec.Code != 401 {
				t.Fatalf("/api/me after logout: code=%d want 401", rec.Code)
			}

			// 10. Revoke device -> 204, second revoke -> 404, subsequent verify -> 404.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("DELETE", "/api/auth/biometric/devices/"+deviceID, tc.rpID, tc.origin, adminTok, "", nil))
			if rec.Code != 204 {
				t.Fatalf("revoke device: code=%d body=%s want 204", rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("DELETE", "/api/auth/biometric/devices/"+deviceID, tc.rpID, tc.origin, adminTok, "", nil))
			if rec.Code != 404 {
				t.Fatalf("second revoke device: code=%d want 404", rec.Code)
			}
			chID, ch = mustFetchChallenge(t, h, tc.rpID, tc.origin, deviceID)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", tc.rpID, tc.origin, "", "", map[string]any{
				"challenge_id": chID,
				"device_id":    deviceID,
				"signature":    sign(tc.rpID, deviceID, ch),
			}))
			if rec.Code != 404 {
				t.Fatalf("verify after revoke: code=%d body=%s want 404", rec.Code, rec.Body.String())
			}

			// 11. Re-enroll after revoke with valid token & fresh keyproof succeeds.
			chID, ch = mustFetchChallenge(t, h, tc.rpID, tc.origin, deviceID)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", tc.rpID, tc.origin, "", testToken, map[string]any{
				"challenge_id":    chID,
				"device_id":       deviceID,
				"device_label":    "Re-enrolled " + tc.platform,
				"platform":        tc.platform,
				"public_key_spki": pubStr,
				"signature":       sign(tc.rpID, deviceID, ch),
			}))
			if rec.Code != 200 {
				t.Fatalf("re-enroll after revoke: code=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestBiometricSecurityRejections(t *testing.T) {
	const testToken = "synthetic-biometric-security-fixture-02"
	t.Setenv(biometricTokenEnvName, sha256Hex(testToken))

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	_, h, adminTok := newBiometricTestServer(t, func() time.Time { return now })
	priv, spkiB64, _ := generateTestP256(t)
	otherPriv, _, _ := generateTestP256(t)

	// Wrong/missing enrollment token -> 401 (does NOT consume challenge).
	chID, ch := mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	for _, badTok := range []string{"", "synthetic-biometric-wrong-fixture"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", badTok, map[string]any{
			"challenge_id":    chID,
			"device_id":       "dev-sec-1",
			"device_label":    "iPhone",
			"platform":        "ios",
			"public_key_spki": spkiB64,
			"signature":       signP256DER(t, priv, "artex.int", "dev-sec-1", ch),
		}))
		if rec.Code != 401 {
			t.Fatalf("enroll with bad token %q: code=%d want 401", badTok, rec.Code)
		}
	}

	// Wrong signature on enroll -> 401 (and consumes challenge!).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-sec-1",
		"device_label":    "iPhone",
		"platform":        "ios",
		"public_key_spki": spkiB64,
		"signature":       signP256DER(t, otherPriv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("enroll with wrong signature: code=%d want 401", rec.Code)
	}
	// Now even the valid signature for the same chID must fail 401 because challenge was consumed.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-sec-1",
		"device_label":    "iPhone",
		"platform":        "ios",
		"public_key_spki": spkiB64,
		"signature":       signP256DER(t, priv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("reusing challenge after bad sig: code=%d want 401", rec.Code)
	}

	// Expired challenge -> 401.
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	now = now.Add(biometricChallengeTTL + time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-sec-1",
		"device_label":    "iPhone",
		"platform":        "ios",
		"public_key_spki": spkiB64,
		"signature":       signP256DER(t, priv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("expired challenge enroll: code=%d want 401", rec.Code)
	}

	// Device-ID mismatch on challenge -> 401.
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-sec-other",
		"device_label":    "iPhone",
		"platform":        "ios",
		"public_key_spki": spkiB64,
		"signature":       signP256DER(t, priv, "artex.int", "dev-sec-other", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("device_id mismatch: code=%d want 401", rec.Code)
	}

	// Enroll properly, then test wrong signature and expired challenge on verify.
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-sec-1",
		"device_label":    "iPhone",
		"platform":        "ios",
		"public_key_spki": spkiB64,
		"signature":       signP256DER(t, priv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 200 {
		t.Fatalf("valid enroll: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify with wrong signature -> 401.
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", "artex.int", "", "", "", map[string]any{
		"challenge_id": chID,
		"device_id":    "dev-sec-1",
		"signature":    signP256DER(t, otherPriv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("verify with wrong signature: code=%d want 401", rec.Code)
	}

	// Verify with expired challenge -> 401.
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-sec-1")
	now = now.Add(biometricChallengeTTL + time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/verify", "artex.int", "", "", "", map[string]any{
		"challenge_id": chID,
		"device_id":    "dev-sec-1",
		"signature":    signP256DER(t, priv, "artex.int", "dev-sec-1", ch),
	}))
	if rec.Code != 401 {
		t.Fatalf("verify with expired challenge: code=%d want 401", rec.Code)
	}

	// Reject non-P-256 public key (Ed25519).
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	chID, ch = mustFetchChallenge(t, h, "artex.int", "", "dev-ed25519")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", testToken, map[string]any{
		"challenge_id":    chID,
		"device_id":       "dev-ed25519",
		"device_label":    "BadKey",
		"platform":        "ios",
		"public_key_spki": base64.StdEncoding.EncodeToString(edSPKI),
		"signature":       signP256DER(t, priv, "artex.int", "dev-ed25519", ch),
	}))
	if rec.Code != 400 {
		t.Fatalf("non-P256 key enroll: code=%d want 400", rec.Code)
	}

	// Untrusted Host / Origin -> 403 across endpoints; anonymous device list/delete -> 401.
	hostCases := []struct {
		name       string
		method     string
		path       string
		host       string
		xfh        string
		origin     string
		remoteAddr string
		bearer     string
		want       int
	}{
		{"evil origin on status", "GET", "/api/auth/biometric/status", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403},
		{"evil host on status", "GET", "/api/auth/biometric/status", "evil.example", "", "", "127.0.0.1:1234", "", 403},
		{"evil origin on challenge", "POST", "/api/auth/biometric/challenge", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403},
		{"evil origin on enroll", "POST", "/api/auth/biometric/enroll", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403},
		{"evil origin on verify", "POST", "/api/auth/biometric/verify", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403},
		{"evil origin on devices", "GET", "/api/auth/biometric/devices", "artex.int", "", "https://evil.example", "127.0.0.1:1234", adminTok, 403},
		{"evil origin on delete", "DELETE", "/api/auth/biometric/devices/dev-sec-1", "artex.int", "", "https://evil.example", "127.0.0.1:1234", adminTok, 403},
		{"untrusted remote spoof XFH", "GET", "/api/auth/biometric/status", "evil.example", "artex.int", "", "203.0.113.9:5555", "", 403},
		{"http downgrade on artex.int", "GET", "/api/auth/biometric/status", "artex.int", "", "http://artex.int", "127.0.0.1:1234", "", 403},
		{"anonymous GET devices", "GET", "/api/auth/biometric/devices", "artex.int", "", "", "127.0.0.1:1234", "", 401},
		{"anonymous DELETE device", "DELETE", "/api/auth/biometric/devices/dev-sec-1", "artex.int", "", "", "127.0.0.1:1234", "", 401},
		{"theeye via loopback proxy", "GET", "/api/auth/biometric/status", "127.0.0.1:3203", "theeye.int", "https://theeye.int", "127.0.0.1:1234", "", 200},
	}
	for _, tc := range hostCases {
		t.Run(tc.name, func(t *testing.T) {
			r := bioReq(tc.method, tc.path, tc.host, tc.origin, tc.bearer, testToken, map[string]any{"device_id": "dev-sec-1"})
			r.RemoteAddr = tc.remoteAddr
			if tc.xfh != "" {
				r.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("%s: code=%d want %d (body=%s)", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestBiometricTokenRotationCommaSeparated(t *testing.T) {
	const oldTok = "synthetic-rotation-old-fixture-1"
	const newTok = "synthetic-rotation-new-fixture-2"
	const wrongTok = "synthetic-rotation-wrong-fixture-3"
	t.Setenv(biometricTokenEnvName, sha256Hex(oldTok)+" , "+strings.ToUpper(sha256Hex(newTok)))

	_, h, _ := newBiometricTestServer(t, nil)
	priv, spkiB64, _ := generateTestP256(t)

	for i, tc := range []struct {
		tok  string
		want int
	}{
		{oldTok, 200},
		{newTok, 200},
		{wrongTok, 401},
	} {
		devID := "dev-rot-" + string(rune('a'+i))
		chID, ch := mustFetchChallenge(t, h, "artex.int", "", devID)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/enroll", "artex.int", "", "", tc.tok, map[string]any{
			"challenge_id":    chID,
			"device_id":       devID,
			"device_label":    "Rotation Test",
			"platform":        "ios",
			"public_key_spki": spkiB64,
			"signature":       signP256DER(t, priv, "artex.int", devID, ch),
		}))
		if rec.Code != tc.want {
			t.Errorf("rotation case %d: code=%d want %d (body=%s)", i, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestBiometricRateLimit(t *testing.T) {
	const testToken = "synthetic-rate-limit-fixture-01"
	t.Setenv(biometricTokenEnvName, sha256Hex(testToken))
	_, h, _ := newBiometricTestServer(t, nil)

	for i := range loginMaxAttempts {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/challenge", "artex.int", "", "", "", map[string]any{"device_id": "dev-rl"}))
		if rec.Code != 200 {
			t.Fatalf("attempt %d: code=%d want 200", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/challenge", "artex.int", "", "", "", map[string]any{"device_id": "dev-rl"}))
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over-limit: code=%d Retry-After=%q want 429 + Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestBiometricCorsPreflightAllowsEnrollmentHeader(t *testing.T) {
	h := cors(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("preflight should not reach next handler")
	}))
	r := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:3203/api/auth/biometric/enroll", nil)
	r.RemoteAddr = "127.0.0.1:44444"
	r.Header.Set("X-Forwarded-Host", "artex.int")
	r.Header.Set("Origin", "https://artex.int")
	r.Header.Set("Access-Control-Request-Headers", "content-type,x-artex-biometric-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, biometricTokenHeader) {
		t.Fatalf("Access-Control-Allow-Headers = %q, want %s included", got, biometricTokenHeader)
	}
}

func TestBiometricCapturedHashSurvivesEnvScrub(t *testing.T) {
	const testToken = "synthetic-scrub-fixture-01"
	t.Setenv(biometricTokenEnvName, sha256Hex(testToken))
	s, _, _ := newBiometricTestServer(t, nil)
	s.biometricTokenEnvVal = sha256Hex(testToken)
	s.biometricTokenEnvLocked = true
	t.Setenv(biometricTokenEnvName, "")

	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("GET", "/api/auth/biometric/status", "artex.int", "", "", "", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("status after env scrub: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func mustFetchChallenge(t *testing.T, h http.Handler, rpID, origin, deviceID string) (string, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, bioReq("POST", "/api/auth/biometric/challenge", rpID, origin, "", "", map[string]any{
		"device_id": deviceID,
	}))
	if rec.Code != 200 {
		t.Fatalf("challenge failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
		RPID        string `json:"rp_id"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ChallengeID == "" || out.Challenge == "" || out.RPID != rpID || out.ExpiresIn != 120 {
		t.Fatalf("unexpected challenge response: %+v", out)
	}
	return out.ChallengeID, out.Challenge
}
