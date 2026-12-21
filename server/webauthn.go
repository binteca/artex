package server

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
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
	webauthnChallengeTTL        = 2 * time.Minute
	webauthnChallengeTimeoutMS  = 120000
	webauthnMaxPendingChallenge = 1024

	coseAlgES256 = -7
	coseAlgEdDSA = -8
	coseAlgRS256 = -257

	coseKtyOKP = 1
	coseKtyEC2 = 2
	coseKtyRSA = 3

	coseCrvP256    = 1
	coseCrvEd25519 = 6

	webauthnFlagUP = 0x01
	webauthnFlagUV = 0x04
	webauthnFlagAT = 0x40
	webauthnFlagED = 0x80
)

var (
	errWebAuthnOriginForbidden = errors.New("untrusted WebAuthn origin or host")
	errNoWebAuthnStore         = errors.New("passkey store unavailable")
)

// defaultWebAuthnHosts are the built-in allowed hosts/RP IDs for Artex WebAuthn.
// Non-loopback entries require HTTPS; loopback entries allow HTTP or HTTPS.
var defaultWebAuthnHosts = map[string]bool{
	"artex.int":                    true,
	"artex.binteca.int":            true,
	"theeye.int":                   true,
	"mzimacstudio.tailf9417e.ts.net": true,
	"localhost":                    true,
	"127.0.0.1":                    true,
}

// webauthnStore is the persistence interface for WebAuthn credentials so tests
// can exercise full registration/login flows without PostgreSQL.
type webauthnStore interface {
	CreateWebAuthnCredential(c *db.WebAuthnCredential) (*db.WebAuthnCredential, error)
	ListWebAuthnCredentialsByRP(rpID string) ([]db.WebAuthnCredential, error)
	ListWebAuthnCredentialsByUser(username string) ([]db.WebAuthnCredential, error)
	GetWebAuthnCredentialByRPAndCredID(rpID, credentialID string) (*db.WebAuthnCredential, error)
	UpdateWebAuthnCredentialUsage(id string, newSignCount int64) error
	DeleteWebAuthnCredential(id, username string) (bool, error)
}

func (s *Server) passkeyStore() webauthnStore {
	if s.passkeys != nil {
		return s.passkeys
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// --- single-use challenge store ---

type webauthnChallenge struct {
	kind      string // "register" or "login"
	rpID      string
	origin    string
	username  string
	challenge string // raw base64url (no padding)
	createdAt time.Time
	expiresAt time.Time
}

type webauthnChallengeStore struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]webauthnChallenge
}

func newWebAuthnChallengeStore(now func() time.Time) *webauthnChallengeStore {
	if now == nil {
		now = time.Now
	}
	return &webauthnChallengeStore{
		now:     now,
		entries: make(map[string]webauthnChallenge),
	}
}

func (s *Server) challenges() *webauthnChallengeStore {
	s.webauthnMu.Lock()
	defer s.webauthnMu.Unlock()
	if s.webauthnChallenges == nil {
		s.webauthnChallenges = newWebAuthnChallengeStore(time.Now)
	}
	return s.webauthnChallenges
}

func (c *webauthnChallengeStore) create(kind, rpID, origin, username string) (id string, challenge string, err error) {
	chBuf := make([]byte, 32)
	if _, err := rand.Read(chBuf); err != nil {
		return "", "", err
	}
	idBuf := make([]byte, 24)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", err
	}
	id = base64.RawURLEncoding.EncodeToString(idBuf)
	challenge = base64.RawURLEncoding.EncodeToString(chBuf)

	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]webauthnChallenge)
	}
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= webauthnMaxPendingChallenge {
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
	c.entries[id] = webauthnChallenge{
		kind:      kind,
		rpID:      rpID,
		origin:    origin,
		username:  username,
		challenge: challenge,
		createdAt: now,
		expiresAt: now.Add(webauthnChallengeTTL),
	}
	return id, challenge, nil
}

// consume atomically removes challenge id on first attempt (single-use; replay
// always fails) and checks expiry plus exact binding to kind, rpID, origin, and username.
func (c *webauthnChallengeStore) consume(id, kind, rpID, origin, username string) (string, bool) {
	if id == "" {
		return "", false
	}
	now := c.now()
	c.mu.Lock()
	entry, ok := c.entries[id]
	if ok {
		delete(c.entries, id)
	}
	c.mu.Unlock()
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		return "", false
	}
	if entry.kind != kind || entry.rpID != rpID || entry.origin != origin {
		return "", false
	}
	if entry.username != "" && !strings.EqualFold(entry.username, username) {
		return "", false
	}
	return entry.challenge, true
}

// --- strict origin & RP ID allowlist ---

type webauthnAllowlist struct {
	hosts   map[string]bool // lower-case hostnames
	origins map[string]bool // canonical lower-case scheme://host[:port]
}

func currentWebAuthnAllowlist() webauthnAllowlist {
	al := webauthnAllowlist{
		hosts:   make(map[string]bool, len(defaultWebAuthnHosts)+4),
		origins: make(map[string]bool),
	}
	for h := range defaultWebAuthnHosts {
		al.hosts[h] = true
	}
	raw := strings.TrimSpace(os.Getenv("ARTEX_WEBAUTHN_ALLOWED_ORIGINS"))
	if raw == "" {
		return al
	}
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			if canon, host, ok := parseCanonicalOrigin(entry); ok {
				al.origins[canon] = true
				al.hosts[host] = true
			}
			continue
		}
		// Bare hostname or host:port entry.
		h := strings.ToLower(strings.TrimSuffix(hostnameOnly(entry), "."))
		if h != "" && !strings.ContainsAny(h, "/?@# \t\r\n") {
			al.hosts[h] = true
		}
	}
	return al
}

func parseCanonicalOrigin(raw string) (canonical string, hostName string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", "", false
	}
	hn := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if hn == "" {
		return "", "", false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return "", "", false
		}
	}
	hostPart := formatHostForOrigin(hn, port, scheme)
	return scheme + "://" + hostPart, hn, true
}

func formatHostForOrigin(hostname, port, scheme string) string {
	host := hostname
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return host
	}
	return host + ":" + port
}

func hostnameOnly(hostPort string) string {
	u := url.URL{Host: strings.TrimSpace(hostPort)}
	return u.Hostname()
}

func splitHostPortSafe(hostPort string) (hostname, port string) {
	u := url.URL{Host: strings.TrimSpace(hostPort)}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), u.Port()
}

func (al webauthnAllowlist) originAllowed(canonical, scheme, hostname string) bool {
	if al.origins[canonical] {
		return true
	}
	if !al.hosts[hostname] {
		return false
	}
	if isLoopbackHost(hostname) {
		return scheme == "http" || scheme == "https"
	}
	return scheme == "https"
}

func isTrustedWebAuthnProxy(r *http.Request, trusted []netip.Prefix) bool {
	peer := peerIP(r)
	if isLoopbackHost(peer) {
		return true
	}
	addr, err := netip.ParseAddr(peer)
	return err == nil && isTrusted(addr, trusted)
}

func firstForwardedValue(r *http.Request, header string) string {
	raw := r.Header.Get(header)
	if raw == "" {
		return ""
	}
	first, _, _ := strings.Cut(raw, ",")
	return strings.TrimSpace(first)
}

// forwardedWebAuthnOriginMatches allows cors() to accept verified loopback-proxied
// requests (e.g., TheEye on 127.0.0.1 forwarding X-Forwarded-Host: theeye.int +
// Origin: https://theeye.int) strictly for hosts in the WebAuthn allowlist.
func forwardedWebAuthnOriginMatches(r *http.Request) bool {
	if !isLoopbackHost(peerIP(r)) {
		return false
	}
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" {
		return false
	}
	canon, oHost, ok := parseCanonicalOrigin(rawOrigin)
	if !ok {
		return false
	}
	scheme, _, _ := strings.Cut(canon, "://")
	al := currentWebAuthnAllowlist()
	if !al.originAllowed(canon, scheme, oHost) {
		return false
	}
	xfh := firstForwardedValue(r, "X-Forwarded-Host")
	if xfh == "" {
		return false
	}
	xHost, xPort := splitHostPortSafe(xfh)
	if xHost != oHost {
		return false
	}
	u, _ := url.Parse(canon)
	return formatHostForOrigin(xHost, xPort, scheme) == formatHostForOrigin(oHost, u.Port(), scheme)
}

// resolveWebAuthnContext derives and strictly validates (rpID, origin) from the
// request's Origin, X-Forwarded-Host (trusted proxy/loopback only), and Host.
// Any untrusted, mismatched, or downgraded origin fails closed with errWebAuthnOriginForbidden.
func (s *Server) resolveWebAuthnContext(r *http.Request) (rpID, origin string, err error) {
	al := currentWebAuthnAllowlist()
	trustedPeer := isTrustedWebAuthnProxy(r, s.trustedProxies)

	xfh := ""
	xfp := ""
	if trustedPeer {
		xfh = firstForwardedValue(r, "X-Forwarded-Host")
		xfp = strings.ToLower(firstForwardedValue(r, "X-Forwarded-Proto"))
	}
	effectiveHost := r.Host
	if xfh != "" {
		effectiveHost = xfh
	}
	effHostName, effPort := splitHostPortSafe(effectiveHost)

	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin != "" {
		canon, oHost, ok := parseCanonicalOrigin(rawOrigin)
		if !ok {
			return "", "", errWebAuthnOriginForbidden
		}
		oScheme, _, _ := strings.Cut(canon, "://")
		if !al.originAllowed(canon, oScheme, oHost) {
			return "", "", errWebAuthnOriginForbidden
		}
		// Prevent cross-origin minting between two distinct allowlisted hosts
		// (e.g. Origin: https://theeye.int targeting Host: artex.int).
		if effHostName != "" {
			switch {
			case oHost == effHostName:
				// Exact host match.
			case isLoopbackHost(oHost) && isLoopbackHost(effHostName):
				// Local dev (e.g. localhost:3000 -> 127.0.0.1:8787).
			case trustedPeer && xfh == "" && isLoopbackHost(effHostName):
				// Loopback reverse proxy that did not preserve Host or set X-Forwarded-Host,
				// while Origin is strictly allowlisted above.
			default:
				return "", "", errWebAuthnOriginForbidden
			}
		}
		return oHost, canon, nil
	}

	// No Origin header (e.g. GET /api/auth/passkeys/status or direct CLI check).
	if effHostName == "" || !al.hosts[effHostName] {
		return "", "", errWebAuthnOriginForbidden
	}
	scheme := "https"
	if isLoopbackHost(effHostName) {
		switch {
		case xfp == "https" || r.TLS != nil:
			scheme = "https"
		default:
			scheme = "http"
		}
	}
	canon := scheme + "://" + formatHostForOrigin(effHostName, effPort, scheme)
	if !al.originAllowed(canon, scheme, effHostName) {
		return "", "", errWebAuthnOriginForbidden
	}
	return effHostName, canon, nil
}

// --- minimal strict RFC 8949 CBOR decoder ---

type cborPair struct {
	key any
	val any
}

type cborMap struct {
	pairs []cborPair
}

func (m cborMap) getString(k string) (any, bool) {
	for _, p := range m.pairs {
		if ks, ok := p.key.(string); ok && ks == k {
			return p.val, true
		}
	}
	return nil, false
}

func (m cborMap) getInt(k int64) (any, bool) {
	for _, p := range m.pairs {
		if ki, ok := p.key.(int64); ok && ki == k {
			return p.val, true
		}
	}
	return nil, false
}

const (
	cborMaxDepth = 16
	cborMaxItems = 1024
)

func cborDecodeOne(data []byte) (any, []byte, error) {
	return cborDecodeDepth(data, 0)
}

func cborDecodeDepth(data []byte, depth int) (any, []byte, error) {
	if depth > cborMaxDepth {
		return nil, nil, errors.New("cbor nesting too deep")
	}
	if len(data) == 0 {
		return nil, nil, errors.New("cbor truncated input")
	}
	initial := data[0]
	major := initial >> 5
	ai := initial & 0x1f
	rem := data[1:]

	readArg := func() (uint64, error) {
		switch {
		case ai < 24:
			return uint64(ai), nil
		case ai == 24:
			if len(rem) < 1 {
				return 0, errors.New("cbor truncated uint8")
			}
			v := uint64(rem[0])
			rem = rem[1:]
			return v, nil
		case ai == 25:
			if len(rem) < 2 {
				return 0, errors.New("cbor truncated uint16")
			}
			v := uint64(binary.BigEndian.Uint16(rem[:2]))
			rem = rem[2:]
			return v, nil
		case ai == 26:
			if len(rem) < 4 {
				return 0, errors.New("cbor truncated uint32")
			}
			v := uint64(binary.BigEndian.Uint32(rem[:4]))
			rem = rem[4:]
			return v, nil
		case ai == 27:
			if len(rem) < 8 {
				return 0, errors.New("cbor truncated uint64")
			}
			v := binary.BigEndian.Uint64(rem[:8])
			rem = rem[8:]
			return v, nil
		default:
			return 0, fmt.Errorf("cbor unsupported additional info %d", ai)
		}
	}

	switch major {
	case 0: // unsigned integer
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg <= math.MaxInt64 {
			return int64(arg), rem, nil
		}
		return arg, rem, nil
	case 1: // negative integer
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg > math.MaxInt64 {
			return nil, nil, errors.New("cbor negative integer overflow")
		}
		return -1 - int64(arg), rem, nil
	case 2: // byte string
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg > uint64(len(rem)) {
			return nil, nil, errors.New("cbor byte string exceeds buffer")
		}
		out := make([]byte, int(arg))
		copy(out, rem[:int(arg)])
		return out, rem[int(arg):], nil
	case 3: // text string
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg > uint64(len(rem)) {
			return nil, nil, errors.New("cbor text string exceeds buffer")
		}
		raw := rem[:int(arg)]
		if !utf8.Valid(raw) {
			return nil, nil, errors.New("cbor text string invalid UTF-8")
		}
		return string(raw), rem[int(arg):], nil
	case 4: // array
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg > cborMaxItems {
			return nil, nil, errors.New("cbor array too large")
		}
		arr := make([]any, 0, int(arg))
		for range int(arg) {
			var item any
			item, rem, err = cborDecodeDepth(rem, depth+1)
			if err != nil {
				return nil, nil, err
			}
			arr = append(arr, item)
		}
		return arr, rem, nil
	case 5: // map
		arg, err := readArg()
		if err != nil {
			return nil, nil, err
		}
		if arg > cborMaxItems {
			return nil, nil, errors.New("cbor map too large")
		}
		pairs := make([]cborPair, 0, int(arg))
		for range int(arg) {
			var k, v any
			k, rem, err = cborDecodeDepth(rem, depth+1)
			if err != nil {
				return nil, nil, err
			}
			v, rem, err = cborDecodeDepth(rem, depth+1)
			if err != nil {
				return nil, nil, err
			}
			pairs = append(pairs, cborPair{key: k, val: v})
		}
		return cborMap{pairs: pairs}, rem, nil
	case 6: // semantic tag
		if _, err := readArg(); err != nil {
			return nil, nil, err
		}
		return cborDecodeDepth(rem, depth+1)
	case 7: // simple / float
		switch {
		case ai < 20:
			return uint8(ai), rem, nil
		case ai == 20:
			return false, rem, nil
		case ai == 21:
			return true, rem, nil
		case ai == 22, ai == 23:
			return nil, rem, nil
		case ai == 24:
			if len(rem) < 1 {
				return nil, nil, errors.New("cbor truncated simple value")
			}
			return rem[0], rem[1:], nil
		case ai == 25:
			if len(rem) < 2 {
				return nil, nil, errors.New("cbor truncated float16")
			}
			return nil, rem[2:], nil
		case ai == 26:
			if len(rem) < 4 {
				return nil, nil, errors.New("cbor truncated float32")
			}
			return nil, rem[4:], nil
		case ai == 27:
			if len(rem) < 8 {
				return nil, nil, errors.New("cbor truncated float64")
			}
			return nil, rem[8:], nil
		default:
			return nil, nil, fmt.Errorf("cbor unsupported simple/float ai=%d", ai)
		}
	default:
		return nil, nil, errors.New("cbor invalid major type")
	}
}

// --- COSE public key parsing & WebAuthn cryptographic verification ---

func parseCOSEPublicKey(coseBytes []byte) (crypto.PublicKey, int, error) {
	val, rest, err := cborDecodeOne(coseBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("decode COSE key: %w", err)
	}
	if len(rest) != 0 {
		return nil, 0, errors.New("trailing bytes after COSE key")
	}
	m, ok := val.(cborMap)
	if !ok {
		return nil, 0, errors.New("COSE key is not a CBOR map")
	}
	seenInts := make(map[int64]bool, len(m.pairs))
	for _, p := range m.pairs {
		if k, ok := p.key.(int64); ok {
			if seenInts[k] {
				return nil, 0, fmt.Errorf("duplicate COSE key parameter %d", k)
			}
			seenInts[k] = true
		}
	}
	ktyRaw, ok := m.getInt(1)
	if !ok {
		return nil, 0, errors.New("COSE key missing kty")
	}
	kty, ok := ktyRaw.(int64)
	if !ok {
		return nil, 0, errors.New("COSE kty must be integer")
	}
	algRaw, ok := m.getInt(3)
	if !ok {
		return nil, 0, errors.New("COSE key missing alg")
	}
	alg64, ok := algRaw.(int64)
	if !ok {
		return nil, 0, errors.New("COSE alg must be integer")
	}
	alg := int(alg64)

	switch alg {
	case coseAlgES256:
		if kty != coseKtyEC2 {
			return nil, 0, errors.New("ES256 key must have kty=2 (EC2)")
		}
		crvRaw, _ := m.getInt(-1)
		if crv, ok := crvRaw.(int64); !ok || crv != coseCrvP256 {
			return nil, 0, errors.New("ES256 key must use P-256 curve")
		}
		xRaw, _ := m.getInt(-2)
		yRaw, _ := m.getInt(-3)
		x, okX := xRaw.([]byte)
		y, okY := yRaw.([]byte)
		if !okX || !okY || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("ES256 coordinates must be 32 bytes each")
		}
		uncompressed := make([]byte, 1+32+32)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], x)
		copy(uncompressed[33:65], y)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return nil, 0, fmt.Errorf("invalid P-256 public key point: %w", err)
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
		return pub, alg, nil

	case coseAlgEdDSA:
		if kty != coseKtyOKP {
			return nil, 0, errors.New("EdDSA key must have kty=1 (OKP)")
		}
		crvRaw, _ := m.getInt(-1)
		if crv, ok := crvRaw.(int64); !ok || crv != coseCrvEd25519 {
			return nil, 0, errors.New("EdDSA key must use Ed25519 curve")
		}
		xRaw, _ := m.getInt(-2)
		x, ok := xRaw.([]byte)
		if !ok || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("Ed25519 public key must be 32 bytes")
		}
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pub, x)
		return pub, alg, nil

	case coseAlgRS256:
		if kty != coseKtyRSA {
			return nil, 0, errors.New("RS256 key must have kty=3 (RSA)")
		}
		nRaw, _ := m.getInt(-1)
		eRaw, _ := m.getInt(-2)
		nBytes, okN := nRaw.([]byte)
		eBytes, okE := eRaw.([]byte)
		if !okN || !okE || len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, 0, errors.New("RS256 key missing valid n/e")
		}
		n := new(big.Int).SetBytes(nBytes)
		if bits := n.BitLen(); bits < 2048 || bits > 8192 {
			return nil, 0, fmt.Errorf("RS256 modulus size %d bits out of range", bits)
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() {
			return nil, 0, errors.New("RS256 exponent out of range")
		}
		e := eBig.Int64()
		if e < 3 || e > math.MaxInt32 || e%2 == 0 {
			return nil, 0, errors.New("RS256 exponent must be an odd integer >= 3")
		}
		return &rsa.PublicKey{N: n, E: int(e)}, alg, nil

	default:
		return nil, 0, fmt.Errorf("unsupported COSE algorithm %d", alg)
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := a.(equaler)
	return ok && eq.Equal(b)
}

func verifyWebAuthnSignature(pub crypto.PublicKey, alg int, authData, clientDataJSON, signature []byte) error {
	if len(signature) == 0 {
		return errors.New("empty signature")
	}
	clientHash := sha256.Sum256(clientDataJSON)
	signedData := make([]byte, 0, len(authData)+len(clientHash))
	signedData = append(signedData, authData...)
	signedData = append(signedData, clientHash[:]...)

	switch alg {
	case coseAlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("public key type mismatch for ES256")
		}
		digest := sha256.Sum256(signedData)
		if !ecdsa.VerifyASN1(ecPub, digest[:], signature) {
			return errors.New("ES256 signature verification failed")
		}
		return nil
	case coseAlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("public key type mismatch for RS256")
		}
		digest := sha256.Sum256(signedData)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], signature); err != nil {
			return errors.New("RS256 signature verification failed")
		}
		return nil
	case coseAlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("public key type mismatch for EdDSA")
		}
		if !ed25519.Verify(edPub, signedData, signature) {
			return errors.New("EdDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm %d", alg)
	}
}

// --- authenticatorData & clientDataJSON parsing ---

type parsedAuthData struct {
	RPIDHash      [32]byte
	Flags         byte
	SignCount     uint32
	AAGUID        [16]byte
	CredentialID  []byte
	PublicKeyCOSE []byte
}

func parseAuthenticatorData(raw []byte, requireAttested bool) (*parsedAuthData, error) {
	if len(raw) < 37 {
		return nil, errors.New("authenticatorData too short")
	}
	out := &parsedAuthData{
		Flags:     raw[32],
		SignCount: binary.BigEndian.Uint32(raw[33:37]),
	}
	copy(out.RPIDHash[:], raw[:32])

	hasAT := out.Flags&webauthnFlagAT != 0
	hasED := out.Flags&webauthnFlagED != 0
	if requireAttested && !hasAT {
		return nil, errors.New("authenticatorData missing attested credential data")
	}
	offset := 37
	if hasAT {
		if len(raw) < offset+18 {
			return nil, errors.New("attestedCredentialData header truncated")
		}
		copy(out.AAGUID[:], raw[offset:offset+16])
		credIDLen := int(binary.BigEndian.Uint16(raw[offset+16 : offset+18]))
		if credIDLen == 0 || credIDLen > 1023 || len(raw) < offset+18+credIDLen {
			return nil, errors.New("invalid credential ID length")
		}
		out.CredentialID = make([]byte, credIDLen)
		copy(out.CredentialID, raw[offset+18:offset+18+credIDLen])
		coseStart := offset + 18 + credIDLen
		if coseStart >= len(raw) {
			return nil, errors.New("attestedCredentialData missing public key")
		}
		_, rest, err := cborDecodeOne(raw[coseStart:])
		if err != nil {
			return nil, fmt.Errorf("attestedCredentialData public key: %w", err)
		}
		coseEnd := len(raw) - len(rest)
		out.PublicKeyCOSE = make([]byte, coseEnd-coseStart)
		copy(out.PublicKeyCOSE, raw[coseStart:coseEnd])
		offset = coseEnd
	}
	if hasED {
		if offset >= len(raw) {
			return nil, errors.New("authenticatorData missing declared extensions")
		}
		extVal, rest, err := cborDecodeOne(raw[offset:])
		if err != nil {
			return nil, fmt.Errorf("authenticatorData extensions: %w", err)
		}
		if _, ok := extVal.(cborMap); !ok {
			return nil, errors.New("authenticatorData extensions must be a CBOR map")
		}
		if len(rest) != 0 {
			return nil, errors.New("unexpected trailing bytes after authenticatorData extensions")
		}
	} else if offset != len(raw) {
		return nil, errors.New("unexpected trailing bytes in authenticatorData")
	}
	return out, nil
}

type webauthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func verifyClientData(raw []byte, wantType, wantChallenge, wantOrigin string) error {
	var cd webauthnClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("invalid clientDataJSON")
	}
	if cd.Type != wantType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return errors.New("challenge mismatch")
	}
	if cd.CrossOrigin {
		return errors.New("cross-origin WebAuthn ceremonies are not allowed")
	}
	gotOrigin, _, ok := parseCanonicalOrigin(cd.Origin)
	if !ok || gotOrigin != wantOrigin {
		return errors.New("origin mismatch")
	}
	return nil
}

func verifyRPAndUserFlags(authData *parsedAuthData, rpID string) error {
	wantHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData.RPIDHash[:], wantHash[:]) != 1 {
		return errors.New("rpIdHash mismatch")
	}
	// Require BOTH User Present (UP, bit 0) AND User Verified (UV, bit 2)
	// so platform biometric / device-owner verification is cryptographically enforced.
	if authData.Flags&(webauthnFlagUP|webauthnFlagUV) != (webauthnFlagUP | webauthnFlagUV) {
		return errors.New("user verification (UP+UV) is required")
	}
	return nil
}

func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64url value")
	}
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func sanitizePasskeyLabel(label string, r *http.Request) string {
	clean := strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(label, "")))
	if len(clean) > 120 {
		clean = clean[:120]
		for len(clean) > 0 && !utf8.ValidString(clean) {
			clean = clean[:len(clean)-1]
		}
	}
	if clean != "" {
		return clean
	}
	return defaultPasskeyLabelFromUA(r.UserAgent())
}

func defaultPasskeyLabelFromUA(ua string) string {
	u := strings.ToLower(ua)
	osName := "Device"
	switch {
	case strings.Contains(u, "iphone"):
		osName = "iPhone"
	case strings.Contains(u, "ipad"):
		osName = "iPad"
	case strings.Contains(u, "macintosh") || strings.Contains(u, "mac os"):
		osName = "macOS"
	case strings.Contains(u, "windows"):
		osName = "Windows"
	case strings.Contains(u, "android"):
		osName = "Android"
	case strings.Contains(u, "linux"):
		osName = "Linux"
	}
	browser := ""
	switch {
	case strings.Contains(u, "edg/"):
		browser = "Edge"
	case strings.Contains(u, "chrome/") && !strings.Contains(u, "chromium"):
		browser = "Chrome"
	case strings.Contains(u, "firefox/"):
		browser = "Firefox"
	case strings.Contains(u, "safari/") && !strings.Contains(u, "chrome/"):
		browser = "Safari"
	}
	if browser != "" {
		return osName + " · " + browser
	}
	return osName + " Passkey"
}

func sanitizeTransports(in []string) []string {
	allowed := map[string]bool{
		"internal": true,
		"hybrid":   true,
		"usb":      true,
		"nfc":      true,
		"ble":      true,
	}
	seen := map[string]bool{}
	var out []string
	for _, item := range in {
		v := strings.ToLower(strings.TrimSpace(item))
		if allowed[v] && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func splitTransports(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func webauthnRPName(rpID string) string {
	if rpID == "theeye.int" {
		return "TheEye"
	}
	return "ARTEX"
}

func webauthnUserHandle(username string) string {
	sum := sha256.Sum256([]byte("artex-webauthn-user:" + strings.ToLower(strings.TrimSpace(username))))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := decode(w, r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (s *Server) checkPasskeyLoginRateLimit(w http.ResponseWriter, r *http.Request) (string, bool) {
	ip := clientIP(r, s.trustedProxies)
	if s.loginLimit == nil {
		return ip, true
	}
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return ip, false
	}
	return ip, true
}

// --- API payload types ---

type passkeyDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

type passkeyMetadata struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	RPID       string     `json:"rp_id"`
	Alg        int        `json:"alg"`
	Transports []string   `json:"transports"`
	SignCount  int64      `json:"sign_count"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type passkeyRegisterResponsePayload struct {
	ClientDataJSON     string   `json:"clientDataJSON"`
	AttestationObject  string   `json:"attestationObject"`
	Transports         []string `json:"transports,omitempty"`
	PublicKey          string   `json:"publicKey,omitempty"`
	PublicKeyAlgorithm int      `json:"publicKeyAlgorithm,omitempty"`
}

type passkeyRegisterVerifyRequest struct {
	ChallengeID string                         `json:"challenge_id"`
	Label       string                         `json:"label,omitempty"`
	ID          string                         `json:"id,omitempty"`
	RawID       string                         `json:"rawId,omitempty"`
	Type        string                         `json:"type,omitempty"`
	Response    passkeyRegisterResponsePayload `json:"response"`
	Credential  *struct {
		ID       string                         `json:"id"`
		RawID    string                         `json:"rawId"`
		Type     string                         `json:"type"`
		Response passkeyRegisterResponsePayload `json:"response"`
	} `json:"credential,omitempty"`
}

type passkeyLoginResponsePayload struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

type passkeyLoginVerifyRequest struct {
	ChallengeID string                      `json:"challenge_id"`
	ID          string                      `json:"id,omitempty"`
	RawID       string                      `json:"rawId,omitempty"`
	Type        string                      `json:"type,omitempty"`
	Response    passkeyLoginResponsePayload `json:"response"`
	Credential  *struct {
		ID       string                      `json:"id"`
		RawID    string                      `json:"rawId"`
		Type     string                      `json:"type"`
		Response passkeyLoginResponsePayload `json:"response"`
	} `json:"credential,omitempty"`
}

// --- HTTP Handlers ---

// GET /api/auth/passkeys/status (perm.Public, Cache-Control: no-store)
func (s *Server) passkeysStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, origin, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	creds, err := store.ListWebAuthnCredentialsByRP(rpID)
	if err != nil {
		log.Printf("[webauthn] status query failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":      true,
		"rp_id":        rpID,
		"origin":       origin,
		"has_passkeys": len(creds) > 0,
		"count":        len(creds),
	})
}

// POST /api/auth/passkeys/login/options (perm.Public, rate-limited)
func (s *Server) passkeysLoginOptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, origin, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	if _, ok := s.checkPasskeyLoginRateLimit(w, r); !ok {
		return
	}
	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	creds, err := store.ListWebAuthnCredentialsByRP(rpID)
	if err != nil {
		log.Printf("[webauthn] login options query failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if len(creds) == 0 {
		writeErr(w, 404, "No passkeys registered for this host")
		return
	}
	challengeID, challenge, err := s.challenges().create("login", rpID, origin, "")
	if err != nil {
		log.Printf("[webauthn] generate login challenge failed: %v", err)
		writeErr(w, 500, "Failed to generate challenge")
		return
	}
	allow := make([]passkeyDescriptor, 0, len(creds))
	for _, c := range creds {
		d := passkeyDescriptor{Type: "public-key", ID: c.CredentialID}
		if tr := splitTransports(c.Transports); len(tr) > 0 {
			d.Transports = tr
		}
		allow = append(allow, d)
	}
	writeJSON(w, 200, map[string]any{
		"challenge_id": challengeID,
		"publicKey": map[string]any{
			"challenge":        challenge,
			"rpId":             rpID,
			"timeout":          webauthnChallengeTimeoutMS,
			"userVerification": "required",
			"allowCredentials": allow,
		},
	})
}

// POST /api/auth/passkeys/login/verify (perm.Public, rate-limited)
func (s *Server) passkeysLoginVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rpID, origin, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	ip, ok := s.checkPasskeyLoginRateLimit(w, r)
	if !ok {
		return
	}
	var req passkeyLoginVerifyRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	credID := req.ID
	rawID := req.RawID
	credType := req.Type
	resp := req.Response
	if req.Credential != nil {
		if credID == "" {
			credID = req.Credential.ID
		}
		if rawID == "" {
			rawID = req.Credential.RawID
		}
		if credType == "" {
			credType = req.Credential.Type
		}
		if resp.ClientDataJSON == "" {
			resp = req.Credential.Response
		}
	}
	if credType != "" && credType != "public-key" {
		writeErr(w, 400, "Unsupported credential type")
		return
	}

	// Atomically consume single-use challenge before any cryptographic check.
	challenge, validChallenge := s.challenges().consume(req.ChallengeID, "login", rpID, origin, "")
	if !validChallenge {
		writeErr(w, 401, "Invalid or expired passkey challenge")
		return
	}

	// Determine canonical credential ID (base64url without padding).
	lookupID := rawID
	if lookupID == "" {
		lookupID = credID
	}
	credIDBytes, err := decodeBase64URL(lookupID)
	if err != nil || len(credIDBytes) == 0 {
		writeErr(w, 400, "Invalid credential id")
		return
	}
	canonicalCredID := base64.RawURLEncoding.EncodeToString(credIDBytes)
	if credID != "" && rawID != "" {
		if otherBytes, err := decodeBase64URL(credID); err != nil || subtle.ConstantTimeCompare(otherBytes, credIDBytes) != 1 {
			writeErr(w, 400, "Credential id mismatch")
			return
		}
	}

	clientDataRaw, err := decodeBase64URL(resp.ClientDataJSON)
	if err != nil {
		writeErr(w, 400, "Invalid clientDataJSON")
		return
	}
	if err := verifyClientData(clientDataRaw, "webauthn.get", challenge, origin); err != nil {
		writeErr(w, 401, "Passkey verification failed")
		return
	}

	authDataRaw, err := decodeBase64URL(resp.AuthenticatorData)
	if err != nil {
		writeErr(w, 400, "Invalid authenticatorData")
		return
	}
	authData, err := parseAuthenticatorData(authDataRaw, false)
	if err != nil {
		writeErr(w, 401, "Passkey verification failed")
		return
	}
	if err := verifyRPAndUserFlags(authData, rpID); err != nil {
		writeErr(w, 401, "Biometric verification required")
		return
	}

	sigRaw, err := decodeBase64URL(resp.Signature)
	if err != nil {
		writeErr(w, 400, "Invalid signature")
		return
	}

	store := s.passkeyStore()
	sessStore := s.sessionStore()
	if store == nil || sessStore == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	cred, err := store.GetWebAuthnCredentialByRPAndCredID(rpID, canonicalCredID)
	if err != nil {
		log.Printf("[webauthn] credential lookup failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if cred == nil {
		writeErr(w, 401, "Unknown passkey")
		return
	}

	pubKey, alg, err := parseCOSEPublicKey(cred.PublicKeyCOSE)
	if err != nil || alg != cred.Alg {
		writeErr(w, 401, "Stored passkey is invalid")
		return
	}
	if err := verifyWebAuthnSignature(pubKey, alg, authDataRaw, clientDataRaw, sigRaw); err != nil {
		writeErr(w, 401, "Passkey signature invalid")
		return
	}

	// SignCount rollback protection: when stored signCount > 0, new signCount must strictly increase.
	newSignCount := int64(authData.SignCount)
	if cred.SignCount > 0 && newSignCount <= cred.SignCount {
		log.Printf("[webauthn] signCount rollback rejected for passkey %s (%d <= %d)", cred.ID, newSignCount, cred.SignCount)
		writeErr(w, 401, "Passkey sign counter rollback detected")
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

	u, err := sessStore.GetUserByUsername(cred.Username)
	if err != nil {
		logSessionStoreError("webauthn user lookup", err)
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

	if err := store.UpdateWebAuthnCredentialUsage(cred.ID, newSignCount); err != nil {
		if errors.Is(err, db.ErrWebAuthnSignCountRollback) {
			writeErr(w, 401, "Passkey sign counter rollback detected")
			return
		}
		log.Printf("[webauthn] update usage failed: %v", err)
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
		"token":      tok,
		"username":   u.Username,
		"passkey_id": cred.ID,
	})
}

// GET /api/auth/passkeys (perm.Authenticated, Cache-Control: no-store)
func (s *Server) passkeysList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if _, _, err := s.resolveWebAuthnContext(r); err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	creds, err := store.ListWebAuthnCredentialsByUser(p.Username)
	if err != nil {
		log.Printf("[webauthn] list passkeys failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	out := make([]passkeyMetadata, 0, len(creds))
	for _, c := range creds {
		out = append(out, passkeyMetadata{
			ID:         c.ID,
			Label:      c.Label,
			RPID:       c.RPID,
			Alg:        c.Alg,
			Transports: splitTransports(c.Transports),
			SignCount:  c.SignCount,
			CreatedAt:  c.CreatedAt.UTC(),
			LastUsedAt: c.LastUsedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"passkeys": out})
}

// POST /api/auth/passkeys/register/options (perm.Authenticated, Cache-Control: no-store)
func (s *Server) passkeysRegisterOptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	rpID, origin, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	var req struct {
		Label string `json:"label,omitempty"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	existing, err := store.ListWebAuthnCredentialsByUser(p.Username)
	if err != nil {
		log.Printf("[webauthn] register options query failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	exclude := make([]passkeyDescriptor, 0)
	for _, c := range existing {
		if c.RPID != rpID {
			continue
		}
		d := passkeyDescriptor{Type: "public-key", ID: c.CredentialID}
		if tr := splitTransports(c.Transports); len(tr) > 0 {
			d.Transports = tr
		}
		exclude = append(exclude, d)
	}
	challengeID, challenge, err := s.challenges().create("register", rpID, origin, p.Username)
	if err != nil {
		log.Printf("[webauthn] generate register challenge failed: %v", err)
		writeErr(w, 500, "Failed to generate challenge")
		return
	}
	writeJSON(w, 200, map[string]any{
		"challenge_id": challengeID,
		"publicKey": map[string]any{
			"challenge": challenge,
			"rp": map[string]any{
				"id":   rpID,
				"name": webauthnRPName(rpID),
			},
			"user": map[string]any{
				"id":          webauthnUserHandle(p.Username),
				"name":        p.Username,
				"displayName": p.Username,
			},
			"pubKeyCredParams": []map[string]any{
				{"type": "public-key", "alg": coseAlgES256},
				{"type": "public-key", "alg": coseAlgEdDSA},
				{"type": "public-key", "alg": coseAlgRS256},
			},
			"timeout":     webauthnChallengeTimeoutMS,
			"attestation": "none",
			"authenticatorSelection": map[string]any{
				"authenticatorAttachment": "platform",
				"userVerification":        "required",
				"residentKey":             "preferred",
			},
			"excludeCredentials": exclude,
		},
	})
}

// POST /api/auth/passkeys/register/verify (perm.Authenticated, Cache-Control: no-store)
func (s *Server) passkeysRegisterVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	rpID, origin, err := s.resolveWebAuthnContext(r)
	if err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	var req passkeyRegisterVerifyRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	credID := req.ID
	rawID := req.RawID
	credType := req.Type
	resp := req.Response
	if req.Credential != nil {
		if credID == "" {
			credID = req.Credential.ID
		}
		if rawID == "" {
			rawID = req.Credential.RawID
		}
		if credType == "" {
			credType = req.Credential.Type
		}
		if resp.ClientDataJSON == "" {
			resp = req.Credential.Response
		}
	}
	if credType != "" && credType != "public-key" {
		writeErr(w, 400, "Unsupported credential type")
		return
	}

	// Atomically consume single-use registration challenge bound to this user, RP ID, and origin.
	challenge, validChallenge := s.challenges().consume(req.ChallengeID, "register", rpID, origin, p.Username)
	if !validChallenge {
		writeErr(w, 400, "Invalid or expired registration challenge")
		return
	}

	clientDataRaw, err := decodeBase64URL(resp.ClientDataJSON)
	if err != nil {
		writeErr(w, 400, "Invalid clientDataJSON")
		return
	}
	if err := verifyClientData(clientDataRaw, "webauthn.create", challenge, origin); err != nil {
		writeErr(w, 400, "Client data verification failed: "+err.Error())
		return
	}

	attObjRaw, err := decodeBase64URL(resp.AttestationObject)
	if err != nil {
		writeErr(w, 400, "Invalid attestationObject")
		return
	}
	attVal, rest, err := cborDecodeOne(attObjRaw)
	if err != nil || len(rest) != 0 {
		writeErr(w, 400, "Malformed attestationObject CBOR")
		return
	}
	attMap, ok := attVal.(cborMap)
	if !ok {
		writeErr(w, 400, "attestationObject must be a CBOR map")
		return
	}
	authDataVal, ok := attMap.getString("authData")
	if !ok {
		writeErr(w, 400, "attestationObject missing authData")
		return
	}
	authDataRaw, ok := authDataVal.([]byte)
	if !ok {
		writeErr(w, 400, "attestationObject authData must be bytes")
		return
	}

	authData, err := parseAuthenticatorData(authDataRaw, true)
	if err != nil {
		writeErr(w, 400, "Invalid authenticatorData: "+err.Error())
		return
	}
	if err := verifyRPAndUserFlags(authData, rpID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	canonicalCredID := base64.RawURLEncoding.EncodeToString(authData.CredentialID)
	if credID != "" {
		if b, err := decodeBase64URL(credID); err != nil || subtle.ConstantTimeCompare(b, authData.CredentialID) != 1 {
			writeErr(w, 400, "Credential id does not match attested credential data")
			return
		}
	}
	if rawID != "" {
		if b, err := decodeBase64URL(rawID); err != nil || subtle.ConstantTimeCompare(b, authData.CredentialID) != 1 {
			writeErr(w, 400, "Credential rawId does not match attested credential data")
			return
		}
	}

	pubKey, alg, err := parseCOSEPublicKey(authData.PublicKeyCOSE)
	if err != nil {
		writeErr(w, 400, "Invalid credential public key: "+err.Error())
		return
	}
	if resp.PublicKeyAlgorithm != 0 && resp.PublicKeyAlgorithm != alg {
		writeErr(w, 400, "Public key algorithm mismatch")
		return
	}
	if strings.TrimSpace(resp.PublicKey) != "" {
		spkiRaw, err := decodeBase64URL(resp.PublicKey)
		if err != nil {
			writeErr(w, 400, "Invalid SPKI publicKey")
			return
		}
		spkiPub, err := x509.ParsePKIXPublicKey(spkiRaw)
		if err != nil || !publicKeysEqual(pubKey, spkiPub) {
			writeErr(w, 400, "SPKI publicKey does not match COSE public key")
			return
		}
	}

	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	transports := sanitizeTransports(resp.Transports)
	created, err := store.CreateWebAuthnCredential(&db.WebAuthnCredential{
		ID:            uuid.NewString(),
		Username:      p.Username,
		RPID:          rpID,
		CredentialID:  canonicalCredID,
		PublicKeyCOSE: authData.PublicKeyCOSE,
		Alg:           alg,
		SignCount:     int64(authData.SignCount),
		Transports:    strings.Join(transports, ","),
		Label:         sanitizePasskeyLabel(req.Label, r),
	})
	if err != nil {
		if errors.Is(err, db.ErrWebAuthnCredentialExists) {
			writeErr(w, 409, "This passkey is already registered")
			return
		}
		log.Printf("[webauthn] store credential failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 201, map[string]any{
		"id":         created.ID,
		"label":      created.Label,
		"rp_id":      created.RPID,
		"alg":        created.Alg,
		"transports": splitTransports(created.Transports),
		"created_at": created.CreatedAt.UTC(),
	})
}

// DELETE /api/auth/passkeys/{id} (perm.Authenticated, Cache-Control: no-store)
func (s *Server) passkeysDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if _, _, err := s.resolveWebAuthnContext(r); err != nil {
		writeErr(w, 403, "Forbidden origin for WebAuthn")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "Passkey id is required")
		return
	}
	store := s.passkeyStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	deleted, err := store.DeleteWebAuthnCredential(id, p.Username)
	if err != nil {
		log.Printf("[webauthn] delete credential failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !deleted {
		writeErr(w, 404, "Passkey not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
