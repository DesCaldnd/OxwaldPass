ALTER TABLE app_releases
    ADD COLUMN rsa_signature BYTEA,
    ADD CONSTRAINT app_releases_rsa_signature_check CHECK (
        rsa_signature IS NULL OR (
            octet_length(rsa_signature) = 512 AND signature_ed25519 = ''
        )
    );
