package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrWebAuthnCredentialExists is returned when (rp_id, credential_id) is already registered.
	ErrWebAuthnCredentialExists = errors.New("passkey credential already registered")
	// ErrWebAuthnSignCountRollback is returned when a non-zero sign count fails monotonic progression.
	ErrWebAuthnSignCountRollback = errors.New("passkey sign count rollback detected")
)

// WebAuthnCredential is one row of webauthn_credentials (migration 0043).
type WebAuthnCredential struct {
	ID            string     `json:"id"`
	Username      string     `json:"username"`
	RPID          string     `json:"rp_id"`
	CredentialID  string     `json:"credential_id"`
	PublicKeyCOSE []byte     `json:"-"`
	Alg           int        `json:"alg"`
	SignCount     int64      `json:"sign_count"`
	Transports    string     `json:"transports"`
	Label         string     `json:"label"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
}

const webauthnCols = `id, username, rp_id, credential_id, public_key_cose, alg, sign_count, transports, label, created_at, last_used_at`

func scanWebAuthnCredential(row interface{ Scan(...any) error }) (*WebAuthnCredential, error) {
	var c WebAuthnCredential
	if err := row.Scan(
		&c.ID, &c.Username, &c.RPID, &c.CredentialID,
		&c.PublicKeyCOSE, &c.Alg, &c.SignCount, &c.Transports,
		&c.Label, &c.CreatedAt, &c.LastUsedAt,
	); err != nil {
		return nil, err
	}
	return &c, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateWebAuthnCredential inserts a newly verified WebAuthn passkey credential.
func (d *DB) CreateWebAuthnCredential(c *WebAuthnCredential) (*WebAuthnCredential, error) {
	if c == nil || c.ID == "" || c.Username == "" || c.RPID == "" || c.CredentialID == "" || len(c.PublicKeyCOSE) == 0 {
		return nil, ErrUserInvalid
	}
	row := d.QueryRow(`INSERT INTO webauthn_credentials
	(id, username, rp_id, credential_id, public_key_cose, alg, sign_count, transports, label)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING `+webauthnCols,
		c.ID, strings.TrimSpace(c.Username), strings.ToLower(strings.TrimSpace(c.RPID)),
		c.CredentialID, c.PublicKeyCOSE, c.Alg, c.SignCount, c.Transports, cutUTF8(c.Label, 128))
	created, err := scanWebAuthnCredential(row)
	if isUniqueViolation(err) {
		return nil, ErrWebAuthnCredentialExists
	}
	return created, err
}

// ListWebAuthnCredentialsByRP returns all registered credentials for rpID, newest first.
func (d *DB) ListWebAuthnCredentialsByRP(rpID string) ([]WebAuthnCredential, error) {
	rows, err := d.Query(`SELECT `+webauthnCols+` FROM webauthn_credentials WHERE rp_id=$1 ORDER BY created_at DESC, id ASC`, strings.ToLower(strings.TrimSpace(rpID)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ListWebAuthnCredentialsByUser returns all registered credentials owned by username, newest first.
func (d *DB) ListWebAuthnCredentialsByUser(username string) ([]WebAuthnCredential, error) {
	rows, err := d.Query(`SELECT `+webauthnCols+` FROM webauthn_credentials WHERE lower(username)=lower($1) ORDER BY created_at DESC, id ASC`, strings.TrimSpace(username))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// GetWebAuthnCredentialByRPAndCredID returns the credential for (rpID, credentialID), or nil when absent.
func (d *DB) GetWebAuthnCredentialByRPAndCredID(rpID, credentialID string) (*WebAuthnCredential, error) {
	c, err := scanWebAuthnCredential(d.QueryRow(`SELECT `+webauthnCols+` FROM webauthn_credentials WHERE rp_id=$1 AND credential_id=$2`,
		strings.ToLower(strings.TrimSpace(rpID)), credentialID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// UpdateWebAuthnCredentialUsage atomically advances sign_count (when applicable) and
// records last_used_at. When the stored sign_count > 0, newSignCount MUST be strictly
// greater than the stored value or ErrWebAuthnSignCountRollback is returned.
func (d *DB) UpdateWebAuthnCredentialUsage(id string, newSignCount int64) error {
	res, err := d.Exec(`UPDATE webauthn_credentials
SET sign_count = $2, last_used_at = NOW()
WHERE id = $1 AND (sign_count = 0 OR $2 > sign_count)`, id, newSignCount)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		// Distinguish missing row from sign_count rollback.
		var stored int64
		if err := d.QueryRow(`SELECT sign_count FROM webauthn_credentials WHERE id=$1`, id).Scan(&stored); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return sql.ErrNoRows
			}
			return err
		}
		return ErrWebAuthnSignCountRollback
	}
	return nil
}

// DeleteWebAuthnCredential deletes the credential id owned by username.
func (d *DB) DeleteWebAuthnCredential(id, username string) (bool, error) {
	res, err := d.Exec(`DELETE FROM webauthn_credentials WHERE id=$1 AND lower(username)=lower($2)`, id, strings.TrimSpace(username))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
