-- WebAuthn platform passkey credentials (Touch ID / Face ID / Windows Hello)
-- scoped by Relying Party ID (rp_id) so artex.int, theeye.int, and local
-- workstations maintain isolated biometric credentials against the same store.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL,
    rp_id           TEXT NOT NULL,
    credential_id   TEXT NOT NULL,
    public_key_cose BYTEA NOT NULL,
    alg             INTEGER NOT NULL,
    sign_count      BIGINT NOT NULL DEFAULT 0,
    transports      TEXT NOT NULL DEFAULT '',
    label           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ,
    UNIQUE(rp_id, credential_id)
);

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_rp_id
    ON webauthn_credentials (rp_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_username
    ON webauthn_credentials (lower(username), created_at DESC);
