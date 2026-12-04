CREATE TABLE IF NOT EXISTS device_passkey_ceremonies (
    device_code_hash TEXT PRIMARY KEY REFERENCES device_codes(device_code_hash) ON DELETE CASCADE,
    session_hash     TEXT NOT NULL,
    session_data     JSONB NOT NULL,
    identifier       TEXT NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_passkey_ceremonies_expires
    ON device_passkey_ceremonies (expires_at);

CREATE TABLE IF NOT EXISTS device_login_rate_limits (
    rate_key   TEXT PRIMARY KEY,
    attempts   INTEGER NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_login_rate_limits_expires
    ON device_login_rate_limits (expires_at);
