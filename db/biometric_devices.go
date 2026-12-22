package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// BiometricDevice is one row of biometric_devices (migration 0044).
type BiometricDevice struct {
	ID            string     `json:"id"`
	DeviceID      string     `json:"device_id"`
	Username      string     `json:"username"`
	DeviceLabel   string     `json:"device_label"`
	Platform      string     `json:"platform"`
	PublicKeySPKI string     `json:"-"`
	RPID          string     `json:"rp_id"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

const biometricDeviceCols = `id, device_id, username, device_label, platform, public_key_spki, rp_id, created_at, last_used_at, revoked_at`

func scanBiometricDevice(row interface{ Scan(...any) error }) (*BiometricDevice, error) {
	var d BiometricDevice
	if err := row.Scan(
		&d.ID, &d.DeviceID, &d.Username, &d.DeviceLabel,
		&d.Platform, &d.PublicKeySPKI, &d.RPID,
		&d.CreatedAt, &d.LastUsedAt, &d.RevokedAt,
	); err != nil {
		return nil, err
	}
	return &d, nil
}

// UpsertBiometricDevice registers a new native biometric device key or
// re-activates/updates an existing device_id (clearing revoked_at on re-enroll
// with a valid enrollment token and fresh key proof).
func (d *DB) UpsertBiometricDevice(dev *BiometricDevice) (*BiometricDevice, error) {
	if dev == nil ||
		strings.TrimSpace(dev.ID) == "" ||
		strings.TrimSpace(dev.DeviceID) == "" ||
		strings.TrimSpace(dev.Username) == "" ||
		strings.TrimSpace(dev.Platform) == "" ||
		strings.TrimSpace(dev.PublicKeySPKI) == "" ||
		strings.TrimSpace(dev.RPID) == "" {
		return nil, ErrUserInvalid
	}
	row := d.QueryRow(`INSERT INTO biometric_devices
	(id, device_id, username, device_label, platform, public_key_spki, rp_id, last_used_at, revoked_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NULL)
ON CONFLICT (device_id) DO UPDATE SET
	username        = EXCLUDED.username,
	device_label    = EXCLUDED.device_label,
	platform        = EXCLUDED.platform,
	public_key_spki = EXCLUDED.public_key_spki,
	rp_id           = EXCLUDED.rp_id,
	last_used_at    = NOW(),
	revoked_at      = NULL
RETURNING `+biometricDeviceCols,
		strings.TrimSpace(dev.ID),
		strings.TrimSpace(dev.DeviceID),
		strings.TrimSpace(dev.Username),
		cutUTF8(strings.TrimSpace(dev.DeviceLabel), 128),
		strings.ToLower(strings.TrimSpace(dev.Platform)),
		strings.TrimSpace(dev.PublicKeySPKI),
		strings.ToLower(strings.TrimSpace(dev.RPID)),
	)
	return scanBiometricDevice(row)
}

// GetActiveBiometricDevice returns the non-revoked device for deviceID, or nil when absent or revoked.
func (d *DB) GetActiveBiometricDevice(deviceID string) (*BiometricDevice, error) {
	dev, err := scanBiometricDevice(d.QueryRow(
		`SELECT `+biometricDeviceCols+` FROM biometric_devices WHERE device_id = $1 AND revoked_at IS NULL`,
		strings.TrimSpace(deviceID),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return dev, err
}

// TouchBiometricDevice updates last_used_at for an active biometric device.
func (d *DB) TouchBiometricDevice(deviceID string) error {
	_, err := d.Exec(
		`UPDATE biometric_devices SET last_used_at = NOW() WHERE device_id = $1 AND revoked_at IS NULL`,
		strings.TrimSpace(deviceID),
	)
	return err
}

// ListBiometricDevicesByUser returns active (non-revoked) biometric devices owned by username, newest first.
func (d *DB) ListBiometricDevicesByUser(username string) ([]BiometricDevice, error) {
	rows, err := d.Query(
		`SELECT `+biometricDeviceCols+` FROM biometric_devices WHERE lower(username) = lower($1) AND revoked_at IS NULL ORDER BY created_at DESC, id ASC`,
		strings.TrimSpace(username),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BiometricDevice
	for rows.Next() {
		dev, err := scanBiometricDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *dev)
	}
	return out, rows.Err()
}

// RevokeBiometricDevice marks an active device owned by username as revoked.
func (d *DB) RevokeBiometricDevice(deviceID, username string) (bool, error) {
	res, err := d.Exec(
		`UPDATE biometric_devices SET revoked_at = NOW() WHERE device_id = $1 AND lower(username) = lower($2) AND revoked_at IS NULL`,
		strings.TrimSpace(deviceID),
		strings.TrimSpace(username),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
