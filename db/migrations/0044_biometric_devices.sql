-- Native biometric device-key credentials (Face ID / Touch ID / Android BiometricPrompt)
-- backed by hardware/Keychain ECDSA P-256 keys enrolled via a build-injected token.
CREATE TABLE IF NOT EXISTS biometric_devices (
    id              TEXT PRIMARY KEY,
    device_id       TEXT UNIQUE NOT NULL,
    username        TEXT NOT NULL,
    device_label    TEXT NOT NULL DEFAULT '',
    platform        TEXT NOT NULL,
    public_key_spki TEXT NOT NULL,
    rp_id           TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_biometric_devices_username
    ON biometric_devices (lower(username), created_at DESC);

CREATE INDEX IF NOT EXISTS idx_biometric_devices_active
    ON biometric_devices (device_id) WHERE revoked_at IS NULL;
