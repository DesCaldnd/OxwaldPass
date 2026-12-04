package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"testing"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTestPostgres(t *testing.T, schemaPrefix string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("OXWALD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("OXWALD_TEST_DATABASE_URL is unset")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := schemaPrefix + uuid.NewString()
	sanitized := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+sanitized); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+sanitized+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	})
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	poolCfg.ConnConfig.RuntimeParams["search_path"] = sanitized + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestNativeQRPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "qr_test_")
	cfg, err := config.LoadFrom(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBuiltinPassApp(ctx, pool, cfg.IssuerURL); err != nil {
		t.Fatal(err)
	}

	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	a := &webAdapter{
		pool:      pool,
		cfg:       cfg,
		jwtMgr:    auth.NewJWTManager(keys, cfg.IssuerURL, cfg.AccessTokenTTL()),
		oidcStore: oidc.NewPGStore(pool),
	}
	uid, deviceID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, 'fixture', 'fixture@example.invalid')", uid); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO devices (id, user_id, name, platform, ed25519_pub) VALUES ($1, $2, 'Fixture Android', 'ANDROID', $3)", deviceID, uid, []byte(public)); err != nil {
		t.Fatal(err)
	}
	user, _, err := a.loadWebUser(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := a.issueWebSessionTokens(ctx, uid, *user, &deviceID, "", "")
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(verifier))
	started, err := a.StartNativeQR(ctx, web.NativeQRStart{
		DeviceName: "Fixture Windows",
		Challenge:  base64.RawURLEncoding.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	scan := web.NativeQRScan{ID: started.ID, ScanToken: started.ScanToken}
	if _, err := a.InspectNativeQR(ctx, web.NativeQRScan{ID: started.ID, ScanToken: verifier}); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("inspect accepted requester verifier as scan token: %v", err)
	}
	if _, err := a.InspectNativeQR(ctx, scan); err != nil {
		t.Fatal(err)
	}
	poll := web.NativeQRPoll{ID: started.ID, Verifier: verifier}
	if _, err := a.PollNativeQR(ctx, web.NativeQRPoll{ID: started.ID, Verifier: started.ScanToken}, "", ""); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("poll accepted scan token as verifier: %v", err)
	}
	if pending, err := a.PollNativeQR(ctx, poll, "", ""); err != nil || pending.State != "pending" || pending.Tokens != nil {
		t.Fatalf("pending poll: %+#v, %v", pending, err)
	}
	approval := web.NativeQRApproval{
		NativeQRScan: scan,
		DeviceID:     deviceID.String(),
		Number:       started.ExpectedNumber,
		Approve:      true,
		Signature:    make([]byte, ed25519.SignatureSize),
	}
	if _, err := a.ApproveNativeQR(ctx, uid.String(), approver.SessionID, approval); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("invalid signature was accepted: %v", err)
	}
	approval.Signature = ed25519.Sign(private, auth.NativeQRSignatureMessage(
		approval.ID, approval.ScanToken, approval.Number, approval.Approve,
	))
	if state, err := a.ApproveNativeQR(ctx, uid.String(), approver.SessionID, approval); err != nil || state != "approved" {
		t.Fatalf("approve: %s, %v", state, err)
	}

	type pollResult struct {
		result *web.NativeQRStatus
		err    error
	}
	responses := make(chan pollResult, 2)
	for range 2 {
		go func() {
			result, err := a.PollNativeQR(ctx, poll, "", "")
			responses <- pollResult{result, err}
		}()
	}
	var issued *web.TokenPair
	for range 2 {
		response := <-responses
		if response.err != nil {
			t.Fatal(response.err)
		}
		switch response.result.State {
		case "approved":
			if issued != nil || response.result.Tokens == nil {
				t.Fatal("expected exactly one token response")
			}
			issued = response.result.Tokens
		case "consumed":
			if response.result.Tokens != nil {
				t.Fatal("consumed requests never return tokens")
			}
		default:
			t.Fatalf("unexpected state %s", response.result.State)
		}
	}
	if issued == nil || issued.SessionID == approver.SessionID || issued.User.ID != uid.String() {
		t.Fatalf("unexpected issued session: %+#v", issued)
	}
	claims, err := a.jwtMgr.VerifyAccessToken(ctx, issued.AccessToken)
	if err != nil || claims.DeviceID != "" || claims.Subject != uid.String() {
		t.Fatalf("new session inherited approver device or invalid account: %v", err)
	}
}
