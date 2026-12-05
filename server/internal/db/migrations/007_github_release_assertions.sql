CREATE TABLE github_release_assertions (
    token_digest BYTEA PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    request_digest BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_github_release_assertions_expiry ON github_release_assertions (expires_at);
