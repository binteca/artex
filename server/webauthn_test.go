package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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

// --- in-memory webauthnStore for pure-Go unit & handler tests ---

type memPasskeyStore struct {
	mu    sync.Mutex
	creds map[string]db.WebAuthnCredential
}

func newMemPasskeyStore() *memPasskeyStore {
	return &memPasskeyStore{creds: make(map[string]db.WebAuthnCredential)}
}

func (m *memPasskeyStore) CreateWebAuthnCredential(c *db.WebAuthnCredential) (*db.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.creds {
		if existing.RPID == c.RPID && existing.CredentialID == c.CredentialID {
			return nil, db.ErrWebAuthnCredentialExists
		}
	}
	cp := *c
	cp.PublicKeyCOSE = append([]byte(nil), c.PublicKeyCOSE...)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.creds[cp.ID] = cp
	return &cp, nil
}

func (m *memPasskeyStore) ListWebAuthnCredentialsByRP(rpID string) ([]db.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []db.WebAuthnCredential
	for _, c := range m.creds {
		if c.RPID == rpID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *memPasskeyStore) ListWebAuthnCredentialsByUser(username string) ([]db.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []db.WebAuthnCredential
	for _, c := range m.creds {
		if strings.EqualFold(c.Username, username) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *memPasskeyStore) GetWebAuthnCredentialByRPAndCredID(rpID, credentialID string) (*db.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.creds {
		if c.RPID == rpID && c.CredentialID == credentialID {
			cp := c
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memPasskeyStore) UpdateWebAuthnCredentialUsage(id string, newSignCount int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return nil
	}
	if c.SignCount > 0 && newSignCount <= c.SignCount {
		return db.ErrWebAuthnSignCountRollback
	}
	now := time.Now().UTC()
	c.SignCount = newSignCount
	c.LastUsedAt = &now
	m.creds[id] = c
	return nil
}

func (m *memPasskeyStore) DeleteWebAuthnCredential(id, username string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok || !strings.EqualFold(c.Username, username) {
		return false, nil
	}
	delete(m.creds, id)
	return true, nil
}

// --- minimal test CBOR encoder for constructing genuine WebAuthn test vectors ---

func cborHead(major byte, n uint64) []byte {
	base := major << 5
	switch {
	case n < 24:
		return []byte{base | byte(n)}
	case n <= 0xff:
		return []byte{base | 24, byte(n)}
	case n <= 0xffff:
		var b [3]byte
		b[0] = base | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	default:
		var b [5]byte
		b[0] = base | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b[:]
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborHead(3, uint64(len(s))), []byte(s)...)
}

func cborEncodeMap(pairs [][2][]byte) []byte {
	out := cborHead(5, uint64(len(pairs)))
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

func encodeCOSEES256(pub *ecdsa.PublicKey) []byte {
	x := make([]byte, 32)
	y := make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return cborEncodeMap([][2][]byte{
		{cborInt(1), cborInt(coseKtyEC2)},
		{cborInt(3), cborInt(coseAlgES256)},
		{cborInt(-1), cborInt(coseCrvP256)},
		{cborInt(-2), cborBytes(x)},
		{cborInt(-3), cborBytes(y)},
	})
}

func encodeCOSEEd25519(pub ed25519.PublicKey) []byte {
	return cborEncodeMap([][2][]byte{
		{cborInt(1), cborInt(coseKtyOKP)},
		{cborInt(3), cborInt(coseAlgEdDSA)},
		{cborInt(-1), cborInt(coseCrvEd25519)},
		{cborInt(-2), cborBytes(pub)},
	})
}

func encodeCOSERS256(pub *rsa.PublicKey) []byte {
	eBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(eBuf, uint32(pub.E))
	eBytes := bytes.TrimLeft(eBuf, "\x00")
	return cborEncodeMap([][2][]byte{
		{cborInt(1), cborInt(coseKtyRSA)},
		{cborInt(3), cborInt(coseAlgRS256)},
		{cborInt(-1), cborBytes(pub.N.Bytes())},
		{cborInt(-2), cborBytes(eBytes)},
	})
}

func buildAttestationObject(rpID string, flags byte, signCount uint32, credID, coseKey []byte) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)
	if flags&webauthnFlagAT != 0 {
		authData = append(authData, make([]byte, 16)...) // AAGUID
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(credID)))
		authData = append(authData, l[:]...)
		authData = append(authData, credID...)
		authData = append(authData, coseKey...)
	}
	return cborEncodeMap([][2][]byte{
		{cborText("fmt"), cborText("none")},
		{cborText("attStmt"), cborEncodeMap(nil)},
		{cborText("authData"), cborBytes(authData)},
	})
}

func buildAssertionAuthData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)
	return authData
}

func buildClientData(typ, challenge, origin string, crossOrigin bool) []byte {
	b, _ := json.Marshal(map[string]any{
		"type":        typ,
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": crossOrigin,
	})
	return b
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func newWebAuthnTestServer(t *testing.T, nowFn func() time.Time) (*Server, http.Handler, string) {
	t.Helper()
	sessStore := newMemSessions()
	pkStore := newMemPasskeyStore()
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &Server{
		jwtKey:             []byte("0123456789abcdef0123456789abcdef"),
		sessions:           sessStore,
		passkeys:           pkStore,
		webauthnChallenges: newWebAuthnChallengeStore(nowFn),
		loginLimit:         newLoginLimiter(nowFn),
		trustedProxies:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), tok
}

func webauthnReq(method, target, host, origin, token string, body any) *http.Request {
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
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

type testSigner struct {
	name    string
	alg     int
	coseKey []byte
	spki    []byte
	sign    func(t *testing.T, authData, clientData []byte) []byte
}

func makeTestSigners(t *testing.T) []testSigner {
	t.Helper()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSPKI, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return []testSigner{
		{
			name:    "ES256",
			alg:     coseAlgES256,
			coseKey: encodeCOSEES256(&ecKey.PublicKey),
			spki:    ecSPKI,
			sign: func(t *testing.T, authData, clientData []byte) []byte {
				t.Helper()
				ch := sha256.Sum256(clientData)
				msg := append(append([]byte(nil), authData...), ch[:]...)
				digest := sha256.Sum256(msg)
				sig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				return sig
			},
		},
		{
			name:    "EdDSA",
			alg:     coseAlgEdDSA,
			coseKey: encodeCOSEEd25519(edPub),
			spki:    edSPKI,
			sign: func(t *testing.T, authData, clientData []byte) []byte {
				t.Helper()
				ch := sha256.Sum256(clientData)
				msg := append(append([]byte(nil), authData...), ch[:]...)
				return ed25519.Sign(edPriv, msg)
			},
		},
		{
			name:    "RS256",
			alg:     coseAlgRS256,
			coseKey: encodeCOSERS256(&rsaKey.PublicKey),
			spki:    rsaSPKI,
			sign: func(t *testing.T, authData, clientData []byte) []byte {
				t.Helper()
				ch := sha256.Sum256(clientData)
				msg := append(append([]byte(nil), authData...), ch[:]...)
				digest := sha256.Sum256(msg)
				sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				return sig
			},
		},
	}
}

func TestWebAuthnAlgorithmsRegisterLoginAndLogoutRevocation(t *testing.T) {
	for _, signer := range makeTestSigners(t) {
		t.Run(signer.name, func(t *testing.T) {
			_, h, tok := newWebAuthnTestServer(t, nil)
			const (
				rpID   = "artex.int"
				origin = "https://artex.int"
			)

			// 1. Initial status reports has_passkeys=false.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("GET", "/api/auth/passkeys/status", rpID, "", "", nil))
			if rec.Code != 200 {
				t.Fatalf("status: code=%d body=%s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			var st struct {
				Enabled     bool   `json:"enabled"`
				RPID        string `json:"rp_id"`
				Origin      string `json:"origin"`
				HasPasskeys bool   `json:"has_passkeys"`
				Count       int    `json:"count"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			if !st.Enabled || st.RPID != rpID || st.Origin != origin || st.HasPasskeys || st.Count != 0 {
				t.Fatalf("unexpected initial status: %+v", st)
			}

			// Login options returns 404 when no passkeys exist.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/options", rpID, origin, "", map[string]any{}))
			if rec.Code != 404 {
				t.Fatalf("login/options empty: code=%d want 404", rec.Code)
			}

			// 2. Register options (authenticated).
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/options", rpID, origin, tok, map[string]any{"label": "Mac Studio"}))
			if rec.Code != 200 {
				t.Fatalf("register/options: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var regOpts struct {
				ChallengeID string `json:"challenge_id"`
				PublicKey   struct {
					Challenge string `json:"challenge"`
					RP        struct {
						ID string `json:"id"`
					} `json:"rp"`
					AuthenticatorSelection struct {
						AuthenticatorAttachment string `json:"authenticatorAttachment"`
						UserVerification        string `json:"userVerification"`
						ResidentKey             string `json:"residentKey"`
					} `json:"authenticatorSelection"`
				} `json:"publicKey"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &regOpts)
			if regOpts.ChallengeID == "" || regOpts.PublicKey.Challenge == "" || regOpts.PublicKey.RP.ID != rpID {
				t.Fatalf("bad register options: %+v", regOpts)
			}
			if regOpts.PublicKey.AuthenticatorSelection.UserVerification != "required" ||
				regOpts.PublicKey.AuthenticatorSelection.AuthenticatorAttachment != "platform" {
				t.Fatalf("bad authenticatorSelection: %+v", regOpts.PublicKey.AuthenticatorSelection)
			}

			// 3. Register verify with UP+UV+AT flags and SPKI cross-check.
			credID := []byte("cred-id-" + signer.name)
			attObj := buildAttestationObject(rpID, webauthnFlagUP|webauthnFlagUV|webauthnFlagAT, 0, credID, signer.coseKey)
			clientData := buildClientData("webauthn.create", regOpts.PublicKey.Challenge, origin, false)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/verify", rpID, origin, tok, map[string]any{
				"challenge_id": regOpts.ChallengeID,
				"label":        "Mac Studio · Touch ID",
				"id":           b64u(credID),
				"rawId":        b64u(credID),
				"type":         "public-key",
				"response": map[string]any{
					"clientDataJSON":     b64u(clientData),
					"attestationObject":  b64u(attObj),
					"transports":         []string{"internal"},
					"publicKey":          b64u(signer.spki),
					"publicKeyAlgorithm": signer.alg,
				},
			}))
			if rec.Code != 201 {
				t.Fatalf("register/verify: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var regRes struct {
				ID    string `json:"id"`
				Label string `json:"label"`
				RPID  string `json:"rp_id"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &regRes)
			if regRes.ID == "" || regRes.RPID != rpID || regRes.Label != "Mac Studio · Touch ID" {
				t.Fatalf("unexpected register response: %+v", regRes)
			}

			// 4. Status now reports has_passkeys=true, count=1.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("GET", "/api/auth/passkeys/status", rpID, "", "", nil))
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			if !st.HasPasskeys || st.Count != 1 {
				t.Fatalf("status after register: %+v", st)
			}

			// 5. Login options.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/options", rpID, origin, "", map[string]any{}))
			if rec.Code != 200 {
				t.Fatalf("login/options: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var loginOpts struct {
				ChallengeID string `json:"challenge_id"`
				PublicKey   struct {
					Challenge        string `json:"challenge"`
					RPID             string `json:"rpId"`
					UserVerification string `json:"userVerification"`
					AllowCredentials []struct {
						ID string `json:"id"`
					} `json:"allowCredentials"`
				} `json:"publicKey"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &loginOpts)
			if loginOpts.PublicKey.UserVerification != "required" || len(loginOpts.PublicKey.AllowCredentials) != 1 || loginOpts.PublicKey.AllowCredentials[0].ID != b64u(credID) {
				t.Fatalf("unexpected login options: %+v", loginOpts)
			}

			// 6. Login verify with valid signature.
			authData := buildAssertionAuthData(rpID, webauthnFlagUP|webauthnFlagUV, 1)
			loginCD := buildClientData("webauthn.get", loginOpts.PublicKey.Challenge, origin, false)
			sig := signer.sign(t, authData, loginCD)
			loginPayload := map[string]any{
				"challenge_id": loginOpts.ChallengeID,
				"id":           b64u(credID),
				"rawId":        b64u(credID),
				"type":         "public-key",
				"response": map[string]any{
					"clientDataJSON":    b64u(loginCD),
					"authenticatorData": b64u(authData),
					"signature":         b64u(sig),
				},
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", loginPayload))
			if rec.Code != 200 {
				t.Fatalf("login/verify: code=%d body=%s", rec.Code, rec.Body.String())
			}
			var loginRes struct {
				Token     string `json:"token"`
				Username  string `json:"username"`
				PasskeyID string `json:"passkey_id"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &loginRes)
			if loginRes.Token == "" || loginRes.Username != artexUsername || loginRes.PasskeyID != regRes.ID {
				t.Fatalf("unexpected login response: %+v", loginRes)
			}

			// 7. Replay of the exact same login assertion MUST fail 401.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", loginPayload))
			if rec.Code != 401 {
				t.Fatalf("replayed login/verify: code=%d want 401", rec.Code)
			}

			// 8. Issued token works on /api/me and /api/auth/passkeys, then is revoked by /api/auth/logout.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("GET", "/api/me", rpID, origin, loginRes.Token, nil))
			if rec.Code != 200 {
				t.Fatalf("/api/me with passkey token: code=%d body=%s", rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("GET", "/api/auth/passkeys", rpID, origin, loginRes.Token, nil))
			if rec.Code != 200 {
				t.Fatalf("list passkeys: code=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "public_key_cose") {
				t.Fatalf("list passkeys leaked public_key_cose: %s", rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/logout", rpID, origin, loginRes.Token, nil))
			if rec.Code != 204 {
				t.Fatalf("logout: code=%d want 204", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("GET", "/api/me", rpID, origin, loginRes.Token, nil))
			if rec.Code != 401 {
				t.Fatalf("/api/me after logout: code=%d want 401", rec.Code)
			}

			// 9. Delete passkey (authenticated with original session).
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("DELETE", "/api/auth/passkeys/"+regRes.ID, rpID, origin, tok, nil))
			if rec.Code != 204 {
				t.Fatalf("delete passkey: code=%d want 204", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, webauthnReq("DELETE", "/api/auth/passkeys/"+regRes.ID, rpID, origin, tok, nil))
			if rec.Code != 404 {
				t.Fatalf("delete already-deleted passkey: code=%d want 404", rec.Code)
			}
		})
	}
}

func TestWebAuthnSecurityRejections(t *testing.T) {
	now := time.Date(2026, 12, 21, 23, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	_, h, tok := newWebAuthnTestServer(t, clock)

	const (
		rpID   = "artex.int"
		origin = "https://artex.int"
	)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coseKey := encodeCOSEES256(&ecKey.PublicKey)
	credID := []byte("sec-cred-1")
	signEC := func(authData, clientData []byte) []byte {
		ch := sha256.Sum256(clientData)
		msg := append(append([]byte(nil), authData...), ch[:]...)
		d := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, ecKey, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	getRegChallenge := func(host, orig string) (string, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/options", host, orig, tok, map[string]any{}))
		if rec.Code != 200 {
			t.Fatalf("register/options (%s): code=%d body=%s", host, rec.Code, rec.Body.String())
		}
		var o struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &o)
		return o.ChallengeID, o.PublicKey.Challenge
	}

	// A. Missing UV flag on registration MUST be rejected (400).
	cid, ch := getRegChallenge(rpID, origin)
	attNoUV := buildAttestationObject(rpID, webauthnFlagUP|webauthnFlagAT, 0, credID, coseKey)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/verify", rpID, origin, tok, map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(buildClientData("webauthn.create", ch, origin, false)),
			"attestationObject": b64u(attNoUV),
		},
	}))
	if rec.Code != 400 {
		t.Fatalf("register without UV: code=%d want 400 body=%s", rec.Code, rec.Body.String())
	}

	// B. SPKI mismatch on registration MUST be rejected (400).
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSPKI, _ := x509.MarshalPKIXPublicKey(&otherKey.PublicKey)
	cid, ch = getRegChallenge(rpID, origin)
	attValid := buildAttestationObject(rpID, webauthnFlagUP|webauthnFlagUV|webauthnFlagAT, 10, credID, coseKey)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/verify", rpID, origin, tok, map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(buildClientData("webauthn.create", ch, origin, false)),
			"attestationObject": b64u(attValid),
			"publicKey":         b64u(otherSPKI),
		},
	}))
	if rec.Code != 400 {
		t.Fatalf("register with mismatched SPKI: code=%d want 400", rec.Code)
	}

	// C. Expired registration challenge MUST be rejected (400).
	cid, ch = getRegChallenge(rpID, origin)
	now = now.Add(3 * time.Minute)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/verify", rpID, origin, tok, map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(buildClientData("webauthn.create", ch, origin, false)),
			"attestationObject": b64u(attValid),
		},
	}))
	if rec.Code != 400 {
		t.Fatalf("register with expired challenge: code=%d want 400", rec.Code)
	}

	// D. Register cleanly with initial signCount=10.
	cid, ch = getRegChallenge(rpID, origin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/register/verify", rpID, origin, tok, map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(buildClientData("webauthn.create", ch, origin, false)),
			"attestationObject": b64u(attValid),
		},
	}))
	if rec.Code != 201 {
		t.Fatalf("valid register: code=%d body=%s", rec.Code, rec.Body.String())
	}

	getLoginChallenge := func() (string, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/options", rpID, origin, "", map[string]any{}))
		if rec.Code != 200 {
			t.Fatalf("login/options: code=%d body=%s", rec.Code, rec.Body.String())
		}
		var o struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &o)
		return o.ChallengeID, o.PublicKey.Challenge
	}

	// E. Missing UV flag on login MUST be rejected (401).
	cid, ch = getLoginChallenge()
	adNoUV := buildAssertionAuthData(rpID, webauthnFlagUP, 11)
	cd := buildClientData("webauthn.get", ch, origin, false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(adNoUV),
			"signature":         b64u(signEC(adNoUV, cd)),
		},
	}))
	if rec.Code != 401 {
		t.Fatalf("login without UV: code=%d want 401", rec.Code)
	}

	// F. Tampered signature MUST be rejected (401).
	cid, ch = getLoginChallenge()
	ad := buildAssertionAuthData(rpID, webauthnFlagUP|webauthnFlagUV, 11)
	cd = buildClientData("webauthn.get", ch, origin, false)
	badSig := signEC(ad, cd)
	badSig[len(badSig)-1] ^= 0xff
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(ad),
			"signature":         b64u(badSig),
		},
	}))
	if rec.Code != 401 {
		t.Fatalf("tampered signature: code=%d want 401", rec.Code)
	}

	// G. Wrong rpIdHash in authenticatorData MUST be rejected (401).
	cid, ch = getLoginChallenge()
	adWrongRP := buildAssertionAuthData("theeye.int", webauthnFlagUP|webauthnFlagUV, 11)
	cd = buildClientData("webauthn.get", ch, origin, false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(adWrongRP),
			"signature":         b64u(signEC(adWrongRP, cd)),
		},
	}))
	if rec.Code != 401 {
		t.Fatalf("wrong rpIdHash: code=%d want 401", rec.Code)
	}

	// H. SignCount rollback (stored=10, new=10, new=9, new=0) MUST be rejected (401); new=11 succeeds.
	for _, sc := range []uint32{10, 9, 0} {
		now = now.Add(2 * time.Minute) // clear rate limit window
		cid, ch = getLoginChallenge()
		adRoll := buildAssertionAuthData(rpID, webauthnFlagUP|webauthnFlagUV, sc)
		cd = buildClientData("webauthn.get", ch, origin, false)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", map[string]any{
			"challenge_id": cid,
			"id":           b64u(credID),
			"response": map[string]any{
				"clientDataJSON":    b64u(cd),
				"authenticatorData": b64u(adRoll),
				"signature":         b64u(signEC(adRoll, cd)),
			},
		}))
		if rec.Code != 401 {
			t.Fatalf("signCount rollback (stored=10, new=%d): code=%d want 401", sc, rec.Code)
		}
	}
	now = now.Add(2 * time.Minute)
	cid, ch = getLoginChallenge()
	adGood := buildAssertionAuthData(rpID, webauthnFlagUP|webauthnFlagUV, 11)
	cd = buildClientData("webauthn.get", ch, origin, false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, webauthnReq("POST", "/api/auth/passkeys/login/verify", rpID, origin, "", map[string]any{
		"challenge_id": cid,
		"id":           b64u(credID),
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(adGood),
			"signature":         b64u(signEC(adGood, cd)),
		},
	}))
	if rec.Code != 200 {
		t.Fatalf("signCount advance (10->11): code=%d body=%s", rec.Code, rec.Body.String())
	}

	// I. RP isolation: credential enrolled for artex.int must NOT show up for theeye.int.
	theeyeReq := webauthnReq("GET", "/api/auth/passkeys/status", "127.0.0.1:3203", "https://theeye.int", "", nil)
	theeyeReq.Header.Set("X-Forwarded-Host", "theeye.int")
	theeyeReq.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, theeyeReq)
	if rec.Code != 200 {
		t.Fatalf("theeye status: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var st struct {
		RPID        string `json:"rp_id"`
		Origin      string `json:"origin"`
		HasPasskeys bool   `json:"has_passkeys"`
		Count       int    `json:"count"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.RPID != "theeye.int" || st.Origin != "https://theeye.int" || st.HasPasskeys || st.Count != 0 {
		t.Fatalf("unexpected theeye status: %+v", st)
	}
}

func TestWebAuthnOriginAllowlistAndProxyRules(t *testing.T) {
	t.Setenv("ARTEX_WEBAUTHN_ALLOWED_ORIGINS", "https://custom.int")
	_, h, tok := newWebAuthnTestServer(t, nil)

	cases := []struct {
		name       string
		method     string
		path       string
		host       string
		xfh        string
		origin     string
		remoteAddr string
		token      string
		wantCode   int
		wantRPID   string
	}{
		{"artex.int GET no origin", "GET", "/api/auth/passkeys/status", "artex.int", "", "", "127.0.0.1:1234", "", 200, "artex.int"},
		{"theeye.int via loopback proxy", "GET", "/api/auth/passkeys/status", "127.0.0.1:3203", "theeye.int", "https://theeye.int", "127.0.0.1:1234", "", 200, "theeye.int"},
		{"tailscale workstation", "GET", "/api/auth/passkeys/status", "mzimacstudio.tailf9417e.ts.net", "", "https://mzimacstudio.tailf9417e.ts.net", "127.0.0.1:1234", "", 200, "mzimacstudio.tailf9417e.ts.net"},
		{"loopback 127.0.0.1", "GET", "/api/auth/passkeys/status", "127.0.0.1:8787", "", "", "127.0.0.1:1234", "", 200, "127.0.0.1"},
		{"custom env origin", "GET", "/api/auth/passkeys/status", "custom.int", "", "https://custom.int", "127.0.0.1:1234", "", 200, "custom.int"},
		{"evil origin rejected on status", "GET", "/api/auth/passkeys/status", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403, ""},
		{"evil origin rejected on login/options", "POST", "/api/auth/passkeys/login/options", "artex.int", "", "https://evil.example", "127.0.0.1:1234", "", 403, ""},
		{"http downgrade on non-loopback rejected", "GET", "/api/auth/passkeys/status", "artex.int", "", "http://artex.int", "127.0.0.1:1234", "", 403, ""},
		{"cross-origin between allowlisted hosts rejected", "POST", "/api/auth/passkeys/register/options", "artex.int", "", "https://theeye.int", "127.0.0.1:1234", tok, 403, ""},
		{"untrusted remote cannot spoof X-Forwarded-Host", "GET", "/api/auth/passkeys/status", "evil.example", "artex.int", "", "203.0.113.9:5555", "", 403, ""},
		{"anonymous GET /api/auth/passkeys rejected 401", "GET", "/api/auth/passkeys", "artex.int", "", "https://artex.int", "127.0.0.1:1234", "", 401, ""},
		{"anonymous POST register/options rejected 401", "POST", "/api/auth/passkeys/register/options", "artex.int", "", "https://artex.int", "127.0.0.1:1234", "", 401, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Host = tc.host
			r.RemoteAddr = tc.remoteAddr
			if tc.xfh != "" {
				r.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.wantCode {
				t.Fatalf("status=%d want %d body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantRPID != "" {
				var st struct {
					RPID string `json:"rp_id"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &st)
				if st.RPID != tc.wantRPID {
					t.Errorf("rp_id=%q want %q", st.RPID, tc.wantRPID)
				}
			}
		})
	}
}

func TestWebAuthnLoginRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 21, 23, 30, 0, 0, time.UTC)
	_, h, _ := newWebAuthnTestServer(t, func() time.Time { return now })

	for i := range loginMaxAttempts {
		rec := httptest.NewRecorder()
		r := webauthnReq("POST", "/api/auth/passkeys/login/options", "artex.int", "https://artex.int", "", map[string]any{})
		r.Header.Set("X-Forwarded-For", "198.51.100.42")
		h.ServeHTTP(rec, r)
		if rec.Code != 404 {
			t.Fatalf("attempt %d: code=%d want 404", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	r := webauthnReq("POST", "/api/auth/passkeys/login/options", "artex.int", "https://artex.int", "", map[string]any{})
	r.Header.Set("X-Forwarded-For", "198.51.100.42")
	h.ServeHTTP(rec, r)
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("rate-limited attempt: code=%d retry-after=%q want 429", rec.Code, rec.Header().Get("Retry-After"))
	}
}
