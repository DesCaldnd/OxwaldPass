package main

import (
	"errors"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

func TestPasskeyManagementPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "passkeys_test_")
	cfg, err := config.LoadFrom(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	adapter := &webAdapter{pool: pool, cfg: cfg}
	if err := adapter.configurePasskeys(); err != nil {
		t.Fatal(err)
	}

	const password = "fixture password"
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	actor := web.User{ID: uuid.NewString(), Username: "actor"}
	other := web.User{ID: uuid.NewString(), Username: "other"}
	if _, err := pool.Exec(ctx, `
INSERT INTO users (id, username, email, password_hash)
VALUES ($1, 'actor', 'actor@example.invalid', $3), ($2, 'other', 'other@example.invalid', $3)`,
		actor.ID, other.ID, passwordHash); err != nil {
		t.Fatal(err)
	}

	const totpSecret = "JBSWY3DPEHPK3PXP"
	if _, err := pool.Exec(ctx, `INSERT INTO user_totp (user_id, secret_enc, enabled_at) VALUES ($1, $2, NOW())`, actor.ID, []byte(totpSecret)); err != nil {
		t.Fatal(err)
	}

	store := auth.NewPGWebAuthnStore(pool)
	created := time.Now().UTC().Truncate(time.Second)
	lastUsed := created.Add(time.Minute)
	ownKey := auth.WebAuthnCredentialRecord{
		ID: uuid.New(), UserID: uuid.MustParse(actor.ID), Name: "Android",
		CredentialID: []byte("actor-key-material"), PublicKey: []byte("actor-pubkey-material"),
		CreatedAt: created, LastUsedAt: &lastUsed,
	}
	otherKey := auth.WebAuthnCredentialRecord{
		ID: uuid.New(), UserID: uuid.MustParse(other.ID), Name: "Windows",
		CredentialID: []byte("other-key-material"), PublicKey: []byte("other-pubkey-material"),
		CreatedAt: created,
	}
	for _, key := range []auth.WebAuthnCredentialRecord{ownKey, otherKey} {
		if err := store.SaveCredential(ctx, key); err != nil {
			t.Fatal(err)
		}
	}

	keys, err := adapter.ListPasskeys(ctx, actor)
	if err != nil || len(keys) != 1 || keys[0].ID != ownKey.ID.String() || keys[0].Name != ownKey.Name ||
		!keys[0].CreatedAt.Equal(created) || keys[0].LastUsedAt == nil || !keys[0].LastUsedAt.Equal(lastUsed) {
		t.Fatalf("expected actor's key summary, got %+v: %v", keys, err)
	}
	if err := adapter.RevokePasskey(ctx, actor, ownKey.ID.String(), "wrong password", ""); !errors.Is(err, web.ErrInvalidPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := adapter.RevokePasskey(ctx, actor, ownKey.ID.String(), password, ""); !errors.Is(err, web.ErrTOTPRequired) {
		t.Fatalf("missing TOTP: %v", err)
	}
	if err := adapter.RevokePasskey(ctx, actor, ownKey.ID.String(), password, "wrong code"); !errors.Is(err, web.ErrInvalidTOTP) {
		t.Fatalf("wrong TOTP: %v", err)
	}
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.RevokePasskey(ctx, actor, otherKey.ID.String(), password, code); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("revocation of another user's key: %v", err)
	}
	if err := adapter.RevokePasskey(ctx, actor, ownKey.ID.String(), password, code); err != nil {
		t.Fatal(err)
	}
	keys, err = adapter.ListPasskeys(ctx, actor)
	if err != nil || keys == nil || len(keys) != 0 {
		t.Fatalf("expected empty list after revocation, got %+v: %v", keys, err)
	}
	if _, err := adapter.BeginPasskeyLogin(ctx, actor.Username); !errors.Is(err, web.ErrUnauthorized) {
		t.Fatalf("revoked key still eligible for login: %v", err)
	}
	keys, err = adapter.ListPasskeys(ctx, other)
	if err != nil || len(keys) != 1 || keys[0].ID != otherKey.ID.String() {
		t.Fatalf("other user's key changed: %+v: %v", keys, err)
	}
}
