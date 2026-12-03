-- OxwaldPass PostgreSQL 17 initial schema (all 22 core tables + 4 stateful OIDC/QR/Device tables)

CREATE EXTENSION IF NOT EXISTS citext;

-- 1. users
CREATE TABLE IF NOT EXISTS users (
    id                  UUID        PRIMARY KEY,
    username            CITEXT      NOT NULL UNIQUE,
    display_name        TEXT        NOT NULL DEFAULT '',
    email               CITEXT      NOT NULL UNIQUE,
    email_verified_at   TIMESTAMPTZ,
    avatar_url          TEXT        NOT NULL DEFAULT '',
    password_hash       TEXT        NOT NULL DEFAULT '',
    is_owner            BOOLEAN     NOT NULL DEFAULT FALSE,
    theme_mode          TEXT        NOT NULL DEFAULT 'PER_APP'
                                    CHECK (theme_mode IN ('PER_APP', 'UNIFIED_ACCENT')),
    accent_override_hex TEXT        NOT NULL DEFAULT '',
    disabled_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. user_totp
CREATE TABLE IF NOT EXISTS user_totp (
    user_id             UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc          BYTEA       NOT NULL,
    enabled_at          TIMESTAMPTZ,
    backup_codes_hashes TEXT[]      NOT NULL DEFAULT '{}'
);

-- 3. webauthn_credentials
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              UUID        PRIMARY KEY,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   BYTEA       NOT NULL UNIQUE,
    public_key      BYTEA       NOT NULL,
    sign_count      BIGINT      NOT NULL DEFAULT 0,
    name            TEXT        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_id
    ON webauthn_credentials (user_id);

-- 4. registration_settings (singleton)
CREATE TABLE IF NOT EXISTS registration_settings (
    id          SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    mode        TEXT        NOT NULL DEFAULT 'INVITE_ONLY'
                            CHECK (mode IN ('INVITE_ONLY', 'APPROVAL_QUEUE', 'CLOSED')),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO registration_settings (id, mode)
VALUES (1, 'INVITE_ONLY')
ON CONFLICT (id) DO NOTHING;

-- 5. invites
CREATE TABLE IF NOT EXISTS invites (
    id                UUID        PRIMARY KEY,
    code              TEXT        NOT NULL UNIQUE,
    token             TEXT        NOT NULL UNIQUE,
    created_by        UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_group_type TEXT        NOT NULL DEFAULT 'NONE'
                                  CHECK (target_group_type IN ('NONE', 'FAMILY', 'TEAM')),
    target_group_id   UUID,
    target_role       TEXT        NOT NULL DEFAULT '',
    max_uses          INT         NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    used_count        INT         NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_invites_created_by ON invites (created_by);

-- 6. access_requests
CREATE TABLE IF NOT EXISTS access_requests (
    id            UUID        PRIMARY KEY,
    username      CITEXT      NOT NULL,
    email         CITEXT      NOT NULL,
    display_name  TEXT        NOT NULL DEFAULT '',
    password_hash TEXT        NOT NULL DEFAULT '',
    note          TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL DEFAULT 'PENDING'
                              CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewed_by   UUID        REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_requests_status_created
    ON access_requests (status, created_at DESC);

-- 7. families
CREATE TABLE IF NOT EXISTS families (
    id         UUID        PRIMARY KEY,
    name       TEXT        NOT NULL,
    owner_id   UUID        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. family_members (hard DB invariant: user_id PRIMARY KEY enforces max 1 family per user)
CREATE TABLE IF NOT EXISTS family_members (
    user_id   UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    family_id UUID        NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    role      TEXT        NOT NULL CHECK (role IN ('OWNER', 'ADULT', 'MEMBER')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_family_members_family_id
    ON family_members (family_id);

-- 9. teams
CREATE TABLE IF NOT EXISTS teams (
    id         UUID        PRIMARY KEY,
    name       TEXT        NOT NULL,
    owner_id   UUID        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. team_members
CREATE TABLE IF NOT EXISTS team_members (
    team_id    UUID        NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT        NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'MEMBER', 'GUEST')),
    joined_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_team_members_user_id
    ON team_members (user_id);

-- 14. apps (created before tables referencing apps.app_id)
CREATE TABLE IF NOT EXISTS apps (
    app_id             TEXT        PRIMARY KEY,
    tier               TEXT        NOT NULL DEFAULT 'EXTERNAL'
                                   CHECK (tier IN ('ECOSYSTEM', 'EXTERNAL')),
    client_secret_hash TEXT        NOT NULL DEFAULT '',
    redirect_uris      TEXT[]      NOT NULL DEFAULT '{}',
    allowed_scopes     TEXT[]      NOT NULL DEFAULT '{}',
    manifest_json      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. team_app_permissions
CREATE TABLE IF NOT EXISTS team_app_permissions (
    team_id          UUID  NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    app_id           TEXT  NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    permissions_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (team_id, app_id)
);

-- 12. devices
CREATE TABLE IF NOT EXISTS devices (
    id                 UUID        PRIMARY KEY,
    user_id            UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name               TEXT        NOT NULL,
    platform           TEXT        NOT NULL,
    ed25519_pub        BYTEA       NOT NULL,
    x25519_pub         BYTEA       NOT NULL DEFAULT '\x'::bytea,
    capabilities       TEXT[]      NOT NULL DEFAULT '{}',
    lan_endpoints_json JSONB       NOT NULL DEFAULT '[]'::jsonb,
    ntfy_topic         TEXT        NOT NULL DEFAULT '',
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_user_active
    ON devices (user_id)
    WHERE revoked_at IS NULL;

-- 13. sessions
CREATE TABLE IF NOT EXISTS sessions (
    id                 UUID        PRIMARY KEY,
    user_id            UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id          UUID        REFERENCES devices(id) ON DELETE SET NULL,
    app_id             TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    refresh_token_hash TEXT        NOT NULL UNIQUE,
    scopes             TEXT[]      NOT NULL DEFAULT '{}',
    ip                 INET,
    geo_city           TEXT        NOT NULL DEFAULT '',
    user_agent         TEXT        NOT NULL DEFAULT '',
    sliding_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_refreshed_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions (user_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_device_id
    ON sessions (device_id);

-- 15. app_releases
CREATE TABLE IF NOT EXISTS app_releases (
    id                UUID        PRIMARY KEY,
    app_id            TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    platform          TEXT        NOT NULL,
    version           TEXT        NOT NULL,
    build_number      BIGINT      NOT NULL DEFAULT 0,
    file_path         TEXT        NOT NULL DEFAULT '',
    download_url      TEXT        NOT NULL DEFAULT '',
    sha256            TEXT        NOT NULL,
    signature_ed25519 TEXT        NOT NULL DEFAULT '',
    changelog         TEXT        NOT NULL DEFAULT '',
    published_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, platform, version)
);

CREATE INDEX IF NOT EXISTS idx_app_releases_app_platform_published
    ON app_releases (app_id, platform, published_at DESC);

-- 16. pulse_events
CREATE TABLE IF NOT EXISTS pulse_events (
    event_id      UUID             PRIMARY KEY,
    user_id       UUID             NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id        TEXT             NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    device_id     UUID             REFERENCES devices(id) ON DELETE SET NULL,
    group_id      UUID,
    metric_key    TEXT             NOT NULL,
    kind          TEXT             NOT NULL CHECK (kind IN ('COUNTER', 'GAUGE', 'DURATION', 'LABEL')),
    num_value     DOUBLE PRECISION NOT NULL DEFAULT 0,
    str_value     TEXT             NOT NULL DEFAULT '',
    tags_json     JSONB            NOT NULL DEFAULT '{}'::jsonb,
    payload_bytes INT              NOT NULL CHECK (payload_bytes >= 0 AND payload_bytes <= 4096),
    occurred_at   TIMESTAMPTZ      NOT NULL,
    ingested_at   TIMESTAMPTZ      NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pulse_events_user_occurred
    ON pulse_events (user_id, occurred_at ASC);

CREATE INDEX IF NOT EXISTS idx_pulse_events_app_occurred
    ON pulse_events (app_id, occurred_at ASC);

CREATE INDEX IF NOT EXISTS idx_pulse_events_occurred
    ON pulse_events (occurred_at ASC);

CREATE INDEX IF NOT EXISTS idx_pulse_events_group_occurred
    ON pulse_events (group_id, occurred_at DESC)
    WHERE group_id IS NOT NULL;

-- 17. pulse_daily_agg
CREATE TABLE IF NOT EXISTS pulse_daily_agg (
    day             DATE             NOT NULL,
    user_id         UUID             NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id          TEXT             NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    metric_key      TEXT             NOT NULL,
    group_id        UUID             NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'::uuid,
    sum_val         DOUBLE PRECISION NOT NULL DEFAULT 0,
    count_val       BIGINT           NOT NULL DEFAULT 0,
    min_val         DOUBLE PRECISION NOT NULL DEFAULT 0,
    max_val         DOUBLE PRECISION NOT NULL DEFAULT 0,
    top_labels_json JSONB            NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (day, user_id, app_id, metric_key, group_id)
);

CREATE INDEX IF NOT EXISTS idx_pulse_daily_agg_user_day
    ON pulse_daily_agg (user_id, day DESC);

CREATE INDEX IF NOT EXISTS idx_pulse_daily_agg_group_day
    ON pulse_daily_agg (group_id, day DESC);

-- 18. pulse_quotas
CREATE TABLE IF NOT EXISTS pulse_quotas (
    scope_type TEXT        NOT NULL CHECK (scope_type IN ('GLOBAL', 'APP', 'USER')),
    scope_id   TEXT        NOT NULL,
    max_bytes  BIGINT      NOT NULL CHECK (max_bytes > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_type, scope_id)
);

-- 19. vault_blobs
CREATE TABLE IF NOT EXISTS vault_blobs (
    user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id       TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    slot_key     TEXT        NOT NULL,
    version      BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),
    size_bytes   BIGINT      NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    storage_path TEXT        NOT NULL,
    nonce        BYTEA       NOT NULL,
    kdf_salt     BYTEA       NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, app_id, slot_key)
);

CREATE INDEX IF NOT EXISTS idx_vault_blobs_user_id
    ON vault_blobs (user_id);

-- 20. notifications
CREATE TABLE IF NOT EXISTS notifications (
    id           UUID        PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id       TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    title        TEXT        NOT NULL,
    body         TEXT        NOT NULL DEFAULT '',
    priority     TEXT        NOT NULL DEFAULT 'NORMAL'
                             CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'CRITICAL')),
    actions_json JSONB       NOT NULL DEFAULT '[]'::jsonb,
    collapse_key TEXT        NOT NULL DEFAULT '',
    read_at      TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_created
    ON notifications (user_id, created_at DESC);

-- 21. activity_cards
CREATE TABLE IF NOT EXISTS activity_cards (
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id     TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    device_id  UUID        NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    title      TEXT        NOT NULL,
    subtitle   TEXT        NOT NULL DEFAULT '',
    progress   REAL        NOT NULL DEFAULT 0,
    deep_link  TEXT        NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, app_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_activity_cards_expires
    ON activity_cards (expires_at);

-- 22. automation_rules
CREATE TABLE IF NOT EXISTS automation_rules (
    id            UUID        PRIMARY KEY,
    user_id       UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_app_id TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    event_type    TEXT        NOT NULL,
    target_app_id TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    action_id     TEXT        NOT NULL,
    mapping_json  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    enabled       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_automation_rules_lookup
    ON automation_rules (user_id, source_app_id, event_type)
    WHERE enabled = TRUE;

-- 23. signing_keys (Ed25519 JWKS keys persisted in DB with rotation support)
CREATE TABLE IF NOT EXISTS signing_keys (
    kid             TEXT        PRIMARY KEY,
    algorithm       TEXT        NOT NULL DEFAULT 'EdDSA',
    public_key      BYTEA       NOT NULL,
    private_key_enc BYTEA       NOT NULL,
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at      TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_signing_keys_active
    ON signing_keys (is_active, created_at DESC);

-- 24. oauth_codes (OAuth 2.1 Authorization Code + mandatory PKCE S256)
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash             TEXT        PRIMARY KEY,
    app_id                TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    user_id               UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id             UUID        REFERENCES devices(id) ON DELETE SET NULL,
    redirect_uri          TEXT        NOT NULL,
    scopes                TEXT[]      NOT NULL DEFAULT '{}',
    code_challenge        TEXT        NOT NULL,
    code_challenge_method TEXT        NOT NULL DEFAULT 'S256'
                                      CHECK (code_challenge_method = 'S256'),
    nonce                 TEXT        NOT NULL DEFAULT '',
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oauth_codes_expires
    ON oauth_codes (expires_at);

-- 25. device_codes (RFC 8628 Device Authorization Grant)
CREATE TABLE IF NOT EXISTS device_codes (
    device_code_hash TEXT        PRIMARY KEY,
    user_code        TEXT        NOT NULL UNIQUE,
    app_id           TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    scopes           TEXT[]      NOT NULL DEFAULT '{}',
    user_id          UUID        REFERENCES users(id) ON DELETE CASCADE,
    device_id        UUID        REFERENCES devices(id) ON DELETE SET NULL,
    status           TEXT        NOT NULL DEFAULT 'PENDING'
                                 CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CONSUMED')),
    interval_sec     INT         NOT NULL DEFAULT 5 CHECK (interval_sec > 0),
    last_polled_at   TIMESTAMPTZ,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_codes_expires
    ON device_codes (expires_at);

-- 26. qr_login_challenges (QR + 2-digit number matching login)
CREATE TABLE IF NOT EXISTS qr_login_challenges (
    id                     UUID        PRIMARY KEY,
    challenge_token_hash   TEXT        NOT NULL UNIQUE,
    match_number           SMALLINT    NOT NULL CHECK (match_number BETWEEN 10 AND 99),
    decoy_numbers          SMALLINT[]  NOT NULL,
    app_id                 TEXT        NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    requesting_device_name TEXT        NOT NULL DEFAULT '',
    requesting_platform    TEXT        NOT NULL DEFAULT '',
    requesting_ip          INET,
    status                 TEXT        NOT NULL DEFAULT 'PENDING'
                                       CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CONSUMED')),
    approved_by_user_id    UUID        REFERENCES users(id) ON DELETE CASCADE,
    approved_by_device_id  UUID        REFERENCES devices(id) ON DELETE SET NULL,
    auth_code              TEXT        NOT NULL DEFAULT '',
    expires_at             TIMESTAMPTZ NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qr_login_challenges_expires
    ON qr_login_challenges (expires_at);
