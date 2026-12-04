ALTER TABLE users
    ADD COLUMN appearance_mode TEXT NOT NULL DEFAULT 'SYSTEM'
    CHECK (appearance_mode IN ('SYSTEM', 'LIGHT', 'DARK'));
