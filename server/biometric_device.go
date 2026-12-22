package server

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Autumn-27/artex/db"
)

const (
	biometricTokenEnvName      = "ARTEX_BIOMETRIC_TOKEN_SHA256"
	biometricTokenHeader       = "X-Artex-Biometric-Token"
	biometricDeviceMode        = "device-key"
	biometricSignaturePrefix   = "artex-biometric-v1|"
	biometricChallengeTTL      = 2 * time.Minute
	biometricChallengeTTLSecs  = 120
	biometricMaxPending        = 1024
	biometricMaxDeviceIDLen    = 128
	biometricMaxDeviceLabelLen = 128
)

var allowedBiometricPlatforms = map[string]string{
	"ios":     "iOS Device",
	"macos":   "macOS Device",
	"android": "Android Device",
	"desktop": "Desktop Device",
}

// biometricDeviceStore abstracts biometric_devices persistence so unit tests
// run cleanly without PostgreSQL.
type biometricDeviceStore interface {
	UpsertBiometricDevice(dev *db.BiometricDevice) (*db.BiometricDevice, error)
	GetActiveBiometricDevice(deviceID string) (*db.BiometricDevice, error)
	TouchBiometricDevice(deviceID string) error
	ListBiometricDevicesByUser(username string) ([]db.BiometricDevice, error)
	RevokeBiometricDevice(deviceID, username string) (bool, error)
}

func (s *Server) biometricStore() biometricDeviceStore {
	if s.biometricDevices != nil {
		return s.biometricDevices
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// --- single-use biometric device challenge store ---

type biometricChallengeEntry struct {
	rpID      string
	deviceID  string
	challenge string // 32-byte CSPRNG, base64url unpadded
	createdAt time.Time
	expiresAt time.Time
}

type biometricChallengeStore struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]biometricChallengeEntry
}

func newBiometricChallengeStore(now func() time.Time) *biometricChallengeStore {
	if now == nil {
		now = time.Now
	}
	return &biometricChallengeStore{
		now:     now,
		entries: make(map[string]biometricChallengeEntry),
	}
}

func (s *Server) bioChallenges() *biometricChallengeStore {
	s.biometricMu.Lock()
	defer s.biometricMu.Unlock()
	if s.biometricChallenges == nil {
		s.biometricChallenges = newBiometricChallengeStore(time.Now)
	}
	return s.biometricChallenges
}

func (c *biometricChallengeStore) create(rpID, deviceID string) (challengeID, challenge string, err error) {
	chBuf := make([]byte, 32)
	if _, err := rand.Read(chBuf); err != nil {
		return "", "", err
	}
	idBuf := make([]byte, 24)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", err
	}
	challengeID = base64.RawURLEncoding.EncodeToString(idBuf)
	challenge = base64.RawURLEncoding.EncodeToString(chBuf)

	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]biometricChallengeEntry)
	}
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= biometricMaxPending {
		var oldestKey string
		var oldestAt time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.createdAt.Before(oldestAt) {
				oldestKey, oldestAt = k, e.createdAt
			}
		}
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[challengeID] = biometricChallengeEntry{
		rpID:      rpID,
		deviceID:  deviceID,
		challenge: challenge,
		createdAt: now,
		expiresAt: now.Add(biometricChallengeTTL),
	}
	return challengeID, challenge, nil
}

// consume atomically deletes challengeID on first attempt (single-use; replay
// always fails) and checks TTL plus exact (rpID, deviceID) binding.
func (c *biometricChallengeStore) consume(challengeID, rpID, deviceID string) (string, bool) {
	if challengeID == "" {
		return "", false
	}
	now := c.now()
	c.mu.Lock()
	entry, ok := c.entries[challengeID]
	if ok {
		delete(c.entries, challengeID)
	}
	c.mu.Unlock()
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		return "", false
	}
	if entry.rpID != rpID || entry.deviceID != deviceID {
		return "", false
	}
	return entry.challenge, true
}

// --- token SHA-256 verification (supports comma-separated rotation list) ---

// parseBiometricTokenHashes parses a comma-separated list of 64-hex SHA-256
// digests. Any malformed non-empty entry fails closed (returns nil) so a
// typo never silently degrades security.
func parseBiometricTokenHashes(raw string) [][]byte {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out [][]byte
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if len(part) != 64 {
			return nil
		}
		decoded, err := hex.DecodeString(part)
		if err != nil || len(decoded) != sha256.Size {
			return nil
		}
		out = append(out, decoded)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) biometricTokenHashes() [][]byte {
	var raw string
	if s.biometricTokenEnvLocked {
		raw = s.biometricTokenEnvVal
	} else {
		raw = os.Getenv(biometricTokenEnvName)
	}
	return parseBiometricTokenHashes(raw)
}

func verifyBiometricEnrollmentToken(token string, expectedHashes [][]byte) bool {
	token = strings.TrimSpace(token)
	if token == "" || len(expectedHashes) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	matched := 0
	for _, expected := range expectedHashes {
		if len(expected) == sha256.Size {
			matched |= subtle.ConstantTimeCompare(sum[:], expected)
		}
	}
	return matched == 1
}

// --- key & signature helpers ---

func validBiometricDeviceID(id string) bool {
	if id == "" || len(id) > biometricMaxDeviceIDLen || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeBiometricDeviceLabel(raw, platform string) string {
	s := strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	s = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > biometricMaxDeviceLabelLen {
		var b strings.Builder
		count := 0
		for _, r := range s {
			if count >= biometricMaxDeviceLabelLen {
				break
			}
			b.WriteRune(r)
			count++
		}
		s = strings.TrimSpace(b.String())
	}
	if s == "" {
		if def, ok := allowedBiometricPlatforms[platform]; ok {
			return def
		}
		return "Biometric Device"
	}
	return s
}

// decodeBase64Flexible accepts standard base64 or base64url, with or without
// '=' padding, while rejecting mixed alphabets and non-base64 garbage.
func decodeBase64Flexible(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty base64 input")
	}
	hasStd := strings.ContainsAny(s, "+/")
	hasURL := strings.ContainsAny(s, "-_")
	if hasStd && hasURL {
		return nil, errors.New("mixed base64 alphabets")
	}
	if hasURL {
		if strings.Contains(s, "=") {
			return base64.URLEncoding.DecodeString(s)
		}
		return base64.RawURLEncoding.DecodeString(s)
	}
	if strings.Contains(s, "=") {
		return base64.StdEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// parseBiometricPublicKey parses an ECDSA P-256 public key encoded as base64
// or base64url of either DER SubjectPublicKeyInfo or raw 65-byte uncompressed
// X9.62 (0x04 || X || Y) and returns the parsed key plus canonical standard
// base64 DER SPKI.
func parseBiometricPublicKey(encoded string) (*ecdsa.PublicKey, string, error) {
	raw, err := decodeBase64Flexible(encoded)
	if err != nil {
		return nil, "", fmt.Errorf("invalid public_key_spki encoding: %w", err)
	}
	if len(raw) == 65 && raw[0] == 0x04 {
		ecdhPub, err := ecdh.P256().NewPublicKey(raw)
		if err != nil {
			return nil, "", fmt.Errorf("invalid raw P-256 public key: %w", err)
		}
		spkiDER, err := x509.MarshalPKIXPublicKey(ecdhPub)
		if err != nil {
			return nil, "", fmt.Errorf("marshal P-256 SPKI: %w", err)
		}
		parsed, err := x509.ParsePKIXPublicKey(spkiDER)
		if err != nil {
			return nil, "", fmt.Errorf("re-parse P-256 SPKI: %w", err)
		}
		ecdsaPub, ok := parsed.(*ecdsa.PublicKey)
		if !ok || ecdsaPub.Curve != elliptic.P256() {
			return nil, "", errors.New("not an ECDSA P-256 public key")
		}
		return ecdsaPub, base64.StdEncoding.EncodeToString(spkiDER), nil
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid SPKI public key: %w", err)
	}
	ecdsaPub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || ecdsaPub.Curve != elliptic.P256() {
		return nil, "", errors.New("public key must be ECDSA P-256")
	}
	if _, err := ecdsaPub.ECDH(); err != nil {
		return nil, "", fmt.Errorf("invalid P-256 curve point: %w", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(ecdsaPub)
	if err != nil {
		return nil, "", fmt.Errorf("canonicalize P-256 SPKI: %w", err)
	}
	return ecdsaPub, base64.StdEncoding.EncodeToString(spkiDER), nil
}

func biometricSignedMessage(rpID, deviceID, challenge string) []byte {
	return []byte(biometricSignaturePrefix + rpID + "|" + deviceID + "|" + challenge)
}

// verifyBiometricP256Signature verifies an ECDSA P-256 SHA-256 signature over
// payload, accepting both ASN.1 DER and IEEE P1363 64-byte raw (r || s) forms.
func verifyBiometricP256Signature(pub *ecdsa.PublicKey, payload, sigBytes []byte) bool {
	if pub == nil || pub.Curve != elliptic.P256() || len(sigBytes) == 0 {
		return false
	}
	digest := sha256.Sum256(payload)
	if ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return true
	}
	if len(sigBytes) == 64 {
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if r.Sign() > 0 && s.Sign() > 0 && ecdsa.Verify(pub, digest[:], r, s) {
			return true
		}
	}
	return false
}

func (s *Server) checkBiometricRateLimit(w http.ResponseWriter, r *http.Request) (string, bool) {
	ip := clientIP(r, s.trustedProxies)
	if s.loginLimit == nil {
		return ip, true
	}
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many biometric authentication attempts, try again in %d seconds", secs))
		return ip, false
	}
	return ip, true
}

// --- API wire types ---

type biometricDeviceMetadata struct {
	ID          string     `json:"id"`
	DeviceID    string     `json:"device_id"`
	DeviceLabel string     `json:"device_label"`
	Platform    string     `json:"platform"`
	RPID        string     `json:"rp_id"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

// --- HTTP Handlers ---

// GET /api/auth/biometric/status (perm.Public, Cache-Control: no-store)
func (s *Server) biometricStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, _, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	enabled := len(s.biometricTokenHashes()) > 0
	writeJSON(w, 200, map[string]any{
		"enabled": enabled,
		"mode":    biometricDeviceMode,
		"rp_id":   rpID,
	})
}

// POST /api/auth/biometric/challenge (perm.Public, rate-limited, Cache-Control: no-store)
func (s *Server) biometricChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, _, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	if len(s.biometricTokenHashes()) == 0 {
		writeErr(w, 404, "Biometric device authentication is disabled")
		return
	}
	if _, ok := s.checkBiometricRateLimit(w, r); !ok {
		return
	}
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if !validBiometricDeviceID(deviceID) {
		writeErr(w, 400, "Invalid device_id")
		return
	}
	challengeID, challenge, err := s.bioChallenges().create(rpID, deviceID)
	if err != nil {
		log.Printf("[biometric] generate challenge failed: %v", err)
		writeErr(w, 500, "Failed to generate challenge")
		return
	}
	writeJSON(w, 200, map[string]any{
		"challenge_id": challengeID,
		"challenge":    challenge,
		"rp_id":        rpID,
		"expires_in":   biometricChallengeTTLSecs,
	})
}

// POST /api/auth/biometric/enroll (perm.Public, rate-limited, requires X-Artex-Biometric-Token)
func (s *Server) biometricEnroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, _, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	hashes := s.biometricTokenHashes()
	if len(hashes) == 0 {
		writeErr(w, 404, "Biometric device authentication is disabled")
		return
	}
	ip, ok := s.checkBiometricRateLimit(w, r)
	if !ok {
		return
	}
	if !verifyBiometricEnrollmentToken(r.Header.Get(biometricTokenHeader), hashes) {
		writeErr(w, 401, "Invalid or missing biometric enrollment token")
		return
	}
	var req struct {
		ChallengeID   string `json:"challenge_id"`
		DeviceID      string `json:"device_id"`
		DeviceLabel   string `json:"device_label"`
		Platform      string `json:"platform"`
		PublicKeySPKI string `json:"public_key_spki"`
		Signature     string `json:"signature"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if !validBiometricDeviceID(deviceID) {
		writeErr(w, 400, "Invalid device_id")
		return
	}
	// Atomically consume single-use challenge before verifying signature.
	challenge, validChallenge := s.bioChallenges().consume(strings.TrimSpace(req.ChallengeID), rpID, deviceID)
	if !validChallenge {
		writeErr(w, 401, "Invalid or expired biometric challenge")
		return
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if _, ok := allowedBiometricPlatforms[platform]; !ok {
		writeErr(w, 400, "Unsupported platform")
		return
	}
	pubKey, canonicalSPKI, err := parseBiometricPublicKey(req.PublicKeySPKI)
	if err != nil {
		writeErr(w, 400, "Invalid public_key_spki")
		return
	}
	sigBytes, err := decodeBase64Flexible(req.Signature)
	if err != nil || !verifyBiometricP256Signature(pubKey, biometricSignedMessage(rpID, deviceID, challenge), sigBytes) {
		writeErr(w, 401, "Invalid biometric signature")
		return
	}

	bioStore := s.biometricStore()
	sessStore := s.sessionStore()
	if bioStore == nil || sessStore == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	version := s.pwdVersion.Load()

	u, err := sessStore.GetUserByUsername(artexUsername)
	if err != nil {
		logSessionStoreError("biometric enroll user lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 401, "Operator account not found")
		return
	}
	if u.DisabledAt != nil {
		writeErr(w, 403, "Account is disabled")
		return
	}

	saved, err := bioStore.UpsertBiometricDevice(&db.BiometricDevice{
		ID:            uuid.NewString(),
		DeviceID:      deviceID,
		Username:      u.Username,
		DeviceLabel:   sanitizeBiometricDeviceLabel(req.DeviceLabel, platform),
		Platform:      platform,
		PublicKeySPKI: canonicalSPKI,
		RPID:          rpID,
	})
	if err != nil {
		log.Printf("[biometric] upsert device failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}

	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	if s.loginLimit != nil {
		s.loginLimit.reset(ip)
	}
	writeJSON(w, 200, map[string]any{
		"token":     tok,
		"username":  u.Username,
		"device_id": saved.DeviceID,
	})
}

// POST /api/auth/biometric/verify (perm.Public, rate-limited, no enrollment token required)
func (s *Server) biometricVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, _, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	if len(s.biometricTokenHashes()) == 0 {
		writeErr(w, 404, "Biometric device authentication is disabled")
		return
	}
	ip, ok := s.checkBiometricRateLimit(w, r)
	if !ok {
		return
	}
	var req struct {
		ChallengeID string `json:"challenge_id"`
		DeviceID    string `json:"device_id"`
		Signature   string `json:"signature"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if !validBiometricDeviceID(deviceID) {
		writeErr(w, 400, "Invalid device_id")
		return
	}
	// Atomically consume single-use challenge before device lookup or signature check.
	challenge, validChallenge := s.bioChallenges().consume(strings.TrimSpace(req.ChallengeID), rpID, deviceID)
	if !validChallenge {
		writeErr(w, 401, "Invalid or expired biometric challenge")
		return
	}

	bioStore := s.biometricStore()
	sessStore := s.sessionStore()
	if bioStore == nil || sessStore == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	dev, err := bioStore.GetActiveBiometricDevice(deviceID)
	if err != nil {
		log.Printf("[biometric] device lookup failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if dev == nil {
		writeErr(w, 404, "device not enrolled")
		return
	}

	pubKey, _, err := parseBiometricPublicKey(dev.PublicKeySPKI)
	if err != nil {
		log.Printf("[biometric] stored public key invalid for %s: %v", dev.DeviceID, err)
		writeErr(w, 401, "Stored biometric device key is invalid")
		return
	}
	sigBytes, err := decodeBase64Flexible(req.Signature)
	if err != nil || !verifyBiometricP256Signature(pubKey, biometricSignedMessage(rpID, deviceID, challenge), sigBytes) {
		writeErr(w, 401, "Invalid biometric signature")
		return
	}

	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	version := s.pwdVersion.Load()

	u, err := sessStore.GetUserByUsername(dev.Username)
	if err != nil {
		logSessionStoreError("biometric verify user lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 401, "User not found")
		return
	}
	if u.DisabledAt != nil {
		writeErr(w, 403, "Account is disabled")
		return
	}

	if err := bioStore.TouchBiometricDevice(dev.DeviceID); err != nil {
		log.Printf("[biometric] touch device failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}

	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	if s.loginLimit != nil {
		s.loginLimit.reset(ip)
	}
	writeJSON(w, 200, map[string]any{
		"token":     tok,
		"username":  u.Username,
		"device_id": dev.DeviceID,
	})
}

// GET /api/auth/biometric/devices (perm.Authenticated, Cache-Control: no-store)
func (s *Server) biometricDevicesList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if _, _, err := s.resolveWebAuthnContext(r); err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	store := s.biometricStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	devs, err := store.ListBiometricDevicesByUser(p.Username)
	if err != nil {
		log.Printf("[biometric] list devices failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	out := make([]biometricDeviceMetadata, 0, len(devs))
	for _, d := range devs {
		out = append(out, biometricDeviceMetadata{
			ID:          d.ID,
			DeviceID:    d.DeviceID,
			DeviceLabel: d.DeviceLabel,
			Platform:    d.Platform,
			RPID:        d.RPID,
			CreatedAt:   d.CreatedAt.UTC(),
			LastUsedAt:  d.LastUsedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"devices": out})
}

// DELETE /api/auth/biometric/devices/{device_id} (perm.Authenticated, Cache-Control: no-store)
func (s *Server) biometricDeviceRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if _, _, err := s.resolveWebAuthnContext(r); err != nil {
		writeErr(w, 403, "Forbidden origin or host for biometric auth")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("device_id"))
	if !validBiometricDeviceID(deviceID) {
		writeErr(w, 400, "Invalid device_id")
		return
	}
	store := s.biometricStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	revoked, err := store.RevokeBiometricDevice(deviceID, p.Username)
	if err != nil {
		log.Printf("[biometric] revoke device failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !revoked {
		writeErr(w, 404, "Biometric device not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
