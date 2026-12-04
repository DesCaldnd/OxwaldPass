CREATE TABLE native_qr_logins (
    id                   UUID        PRIMARY KEY,
    scan_token_hash      TEXT        NOT NULL,
    verifier_challenge   TEXT        NOT NULL,
    device_name          TEXT        NOT NULL,
    match_number         SMALLINT    NOT NULL CHECK (match_number BETWEEN 10 AND 99),
    number_choices       SMALLINT[]  NOT NULL,
    status               TEXT        NOT NULL DEFAULT 'pending'
                                     CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    approver_user_id     UUID        REFERENCES users(id) ON DELETE CASCADE,
    approver_session_id  UUID        REFERENCES sessions(id) ON DELETE CASCADE,
    approver_device_id   UUID        REFERENCES devices(id) ON DELETE CASCADE,
    expires_at           TIMESTAMPTZ NOT NULL
);

CREATE INDEX native_qr_logins_expiry ON native_qr_logins(expires_at);
