package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	oxwaldauth "github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}

	ok, err := VerifyPassword("CorrectHorseBatteryStaple!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password to verify, ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("WrongPassword", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}

	if _, err := HashPassword(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("expected ErrEmptyPassword, got %v", err)
	}
	if _, err := VerifyPassword("abc", "not-a-hash"); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("expected ErrInvalidPasswordHash, got %v", err)
	}
}

func TestTOTPAndBackupCodes(t *testing.T) {
	setup, err := GenerateTOTP("OxwaldPass", "alice@oxwald.ru")
	if err != nil {
		t.Fatalf("GenerateTOTP failed: %v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.URL, "otpauth://totp/") {
		t.Fatalf("unexpected totp setup: %+v", setup)
	}
	if len(setup.BackupCodes) != 10 || len(setup.BackupCodeHashes) != 10 {
		t.Fatalf("expected 10 backup codes, got %d / %d", len(setup.BackupCodes), len(setup.BackupCodeHashes))
	}

	now := time.Now()
	code, err := totp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	if !VerifyTOTPAt(code, setup.Secret, now) {
		t.Fatal("expected generated TOTP code to verify")
	}
	if VerifyTOTPAt("000000", setup.Secret, now) && code != "000000" {
		t.Fatal("expected bogus TOTP code to fail")
	}

	// Single-use backup code verification (case & dash insensitive)
	target := strings.ToLower(strings.ReplaceAll(setup.BackupCodes[3], "-", ""))
	remaining, ok := VerifyBackupCode(target, setup.BackupCodeHashes)
	if !ok {
		t.Fatal("expected backup code to verify")
	}
	if len(remaining) != 9 {
		t.Fatalf("expected 9 remaining backup codes, got %d", len(remaining))
	}
	// Reusing the same code must fail
	if _, ok := VerifyBackupCode(setup.BackupCodes[3], remaining); ok {
		t.Fatal("expected consumed backup code to be rejected")
	}
	if _, ok := VerifyBackupCode("XXXX-YYYY", remaining); ok {
		t.Fatal("expected unknown backup code to be rejected")
	}
}

func TestKeyManagerRotationAndEncryption(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySigningKeyStore()
	km := NewKeyManager(store)

	if err := km.LoadOrInit(ctx); err != nil {
		t.Fatalf("LoadOrInit failed: %v", err)
	}
	k1, err := km.ActiveKey()
	if err != nil {
		t.Fatalf("ActiveKey failed: %v", err)
	}

	// Reloading should preserve the existing active key.
	km2 := NewKeyManager(store)
	if err := km2.LoadOrInit(ctx); err != nil {
		t.Fatalf("second LoadOrInit failed: %v", err)
	}
	k1Reloaded, _ := km2.ActiveKey()
	if k1Reloaded.KID != k1.KID {
		t.Fatalf("expected reloaded kid %s, got %s", k1.KID, k1Reloaded.KID)
	}

	// Rotate with 1h grace period: both keys remain in JWKS.
	k2, err := km.Rotate(ctx, time.Hour)
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if k2.KID == k1.KID {
		t.Fatal("expected new KID after rotation")
	}
	jwksRaw, err := km.JWKSJSON()
	if err != nil {
		t.Fatalf("JWKSJSON failed: %v", err)
	}
	var doc JWKSDocument
	if err := json.Unmarshal(jwksRaw, &doc); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	if len(doc.Keys) != 2 {
		t.Fatalf("expected 2 keys in JWKS during grace period, got %d", len(doc.Keys))
	}
	if doc.Keys[0].Kty != "OKP" || doc.Keys[0].Crv != "Ed25519" || doc.Keys[0].Alg != "EdDSA" {
		t.Fatalf("unexpected JWK fields: %+v", doc.Keys[0])
	}

	// Test private key encryption roundtrip (with seed and without seed)
	for _, seed := range []string{"", "super-secret-seed-123"} {
		enc, err := encryptPrivateKey(seed, k1.PrivateKey)
		if err != nil {
			t.Fatalf("encryptPrivateKey(seed=%q): %v", seed, err)
		}
		dec, err := decryptPrivateKey(seed, enc)
		if err != nil {
			t.Fatalf("decryptPrivateKey(seed=%q): %v", seed, err)
		}
		if string(dec) != string(k1.PrivateKey) {
			t.Fatalf("decrypted private key mismatch for seed=%q", seed)
		}
	}
}

func TestJWTInteroperabilityWithOxwaldApi(t *testing.T) {
	ctx := context.Background()
	km := NewKeyManager(NewMemorySigningKeyStore())
	if err := km.LoadOrInit(ctx); err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	baseTime := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	jwtMgr := NewJWTManager(km, "https://oxwald.ru/pass", 15*time.Minute)
	jwtMgr.SetClock(func() time.Time { return baseTime })

	token, err := jwtMgr.SignAccessToken(Claims{
		Subject:   "user-123",
		Email:     "alice@oxwald.ru",
		Name:      "Alice",
		DeviceID:  "dev-456",
		SessionID: "sess-789",
		Audience:  "oxwald-notes",
		AppTier:   "ECOSYSTEM",
		Fam:       "fam-001",
		Teams:     map[string]string{"team-a": "ADMIN", "team-b": "MEMBER"},
		Scope:     "openid profile email pulse:write vault:read",
	})
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}

	// 1. Verify with our own JWTManager
	claims, err := jwtMgr.VerifyAccessToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if claims.Subject != "user-123" || claims.Fam != "fam-001" || claims.FamilyID != "fam-001" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// 2. Serve JWKS via HTTP and verify using OxwaldApi/go/auth JWKSProvider + Verifier!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := km.JWKSJSON()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	jwksProvider := oxwaldauth.NewJWKSProvider(srv.URL, oxwaldauth.WithRefreshInterval(0))
	if err := jwksProvider.Refresh(ctx); err != nil {
		t.Fatalf("OxwaldApi JWKSProvider.Refresh failed: %v", err)
	}

	apiVerifier := oxwaldauth.NewVerifier(
		jwksProvider,
		oxwaldauth.WithIssuer("https://oxwald.ru/pass"),
		oxwaldauth.WithAudience("oxwald-notes"),
		oxwaldauth.WithVerifierClock(func() time.Time { return baseTime.Add(5 * time.Minute) }),
	)

	principal, err := apiVerifier.Verify(ctx, token)
	if err != nil {
		t.Fatalf("OxwaldApi Verifier.Verify failed: %v", err)
	}
	if principal.UserID != "user-123" ||
		principal.DeviceID != "dev-456" ||
		principal.SessionID != "sess-789" ||
		principal.AppID != "oxwald-notes" ||
		principal.AppTier != oxwaldauth.TierEcosystem ||
		principal.Email != "alice@oxwald.ru" ||
		principal.FamilyID != "fam-001" ||
		!principal.HasScope("pulse:write") {
		t.Fatalf("OxwaldApi principal mismatch: %+v", principal)
	}
	if role, ok := principal.TeamRole("team-a"); !ok || role != oxwaldauth.RoleAdmin {
		t.Fatalf("expected team-a ADMIN, got %v %v", role, ok)
	}

	// 3. Expired token is rejected
	jwtMgr.SetClock(func() time.Time { return baseTime.Add(20 * time.Minute) })
	if _, err := jwtMgr.VerifyAccessToken(ctx, token); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestOfflinePassportIssueAndVerify(t *testing.T) {
	ctx := context.Background()
	km := NewKeyManager(NewMemorySigningKeyStore())
	_ = km.LoadOrInit(ctx)

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	pm := NewPassportManager(km, 30*24*time.Hour)
	pm.SetClock(func() time.Time { return now })

	passport, err := pm.Issue(PassportInput{
		UserID:      "u-1",
		DeviceID:    "d-1",
		Email:       "bob@oxwald.ru",
		DisplayName: "Bob",
		FamilyID:    "f-1",
		TeamIDs:     []string{"t-1", "t-2"},
		AppTier:     idv1.AppTier_APP_TIER_ECOSYSTEM,
		Scopes:      []string{"openid", "vault:read"},
	})
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if err := pm.Verify(ctx, passport); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Tampering with signature must fail
	passport.ServerSignatureEd25519[0] ^= 0xFF
	if err := pm.Verify(ctx, passport); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
	passport.ServerSignatureEd25519[0] ^= 0xFF

	// Expired after 31 days
	pm.SetClock(func() time.Time { return now.Add(31 * 24 * time.Hour) })
	if err := pm.Verify(ctx, passport); !errors.Is(err, ErrPassportExpired) {
		t.Fatalf("expected ErrPassportExpired, got %v", err)
	}
}

func TestRevocationHubBackpressureAndReplay(t *testing.T) {
	hub := NewRevocationHub(2)
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	hub.SetClock(func() time.Time { return t0 })

	hub.RevokeSession("u1", "s1", "logout")
	t1 := t0.Add(time.Second)
	hub.SetClock(func() time.Time { return t1 })
	hub.RevokeDevice("u1", "d1", "lost")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Replay since t0 should deliver d1 (strictly after t0).
	ch, unsub := hub.Subscribe(ctx, &t0)
	defer unsub()

	select {
	case ev := <-ch:
		if ev.GetDeviceId() != "d1" {
			t.Fatalf("expected replayed device d1, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for replayed revocation")
	}

	// Slow consumer backpressure: publish 5 events into buffer size 2 without blocking.
	for i := 0; i < 5; i++ {
		hub.RevokeUser("u-burst", "reason")
	}
	if hub.SubscriberCount() != 1 {
		t.Fatalf("expected 1 subscriber, got %d", hub.SubscriberCount())
	}
	unsub()
	if hub.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after unsub, got %d", hub.SubscriberCount())
	}
}

type mockServerStream[T any] struct {
	ctx  context.Context
	sent []T
}

func (m *mockServerStream[T]) Send(msg T) error {
	m.sent = append(m.sent, msg)
	return nil
}
func (m *mockServerStream[T]) SetHeader(metadata.MD) error  { return nil }
func (m *mockServerStream[T]) SendHeader(metadata.MD) error { return nil }
func (m *mockServerStream[T]) SetTrailer(metadata.MD)       {}
func (m *mockServerStream[T]) Context() context.Context     { return m.ctx }
func (m *mockServerStream[T]) SendMsg(any) error            { return nil }
func (m *mockServerStream[T]) RecvMsg(any) error            { return nil }

var _ grpc.ServerStreamingServer[idv1.PollQrLoginResponse] = (*mockServerStream[*idv1.PollQrLoginResponse])(nil)

func TestGRPCAuthServiceFlows(t *testing.T) {
	ctx := context.Background()
	km := NewKeyManager(NewMemorySigningKeyStore())
	_ = km.LoadOrInit(ctx)

	qrStore := NewMemoryQRStore()
	userID := uuid.New()
	deviceID := uuid.New()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	qrStore.RegisterDevice(deviceID, userID, pub)

	qrMgr := NewQRManager(qrStore, func(_ context.Context, _ QRChallenge, _, _ uuid.UUID) (string, string, error) {
		return "issued-auth-code", "oxwald://cb", nil
	})
	passports := NewPassportManager(km, 30*24*time.Hour)
	hub := NewRevocationHub(16)
	svc := NewGRPCService(qrMgr, passports, nil, hub)

	// 1. StartQrLogin
	startResp, err := svc.StartQrLogin(ctx, &idv1.StartQrLoginRequest{
		ClientId:      "oxwald-desktop",
		CodeChallenge: "abc",
		DeviceName:    "Laptop",
	})
	if err != nil {
		t.Fatalf("StartQrLogin: %v", err)
	}
	if len(startResp.NumberMatchingChoices) != 3 {
		t.Fatalf("expected 3 choices, got %v", startResp.NumberMatchingChoices)
	}

	// 2. Start PollQrLogin stream in background
	pollCtx, pollCancel := context.WithTimeout(ctx, 2*time.Second)
	defer pollCancel()
	pollStream := &mockServerStream[*idv1.PollQrLoginResponse]{ctx: pollCtx}
	pollDone := make(chan error, 1)
	go func() {
		pollDone <- svc.PollQrLogin(&idv1.PollQrLoginRequest{ChallengeId: startResp.ChallengeId}, pollStream)
	}()

	time.Sleep(30 * time.Millisecond)

	// 3. Invalid signature must be rejected with PermissionDenied
	_, err = svc.ApproveQrLogin(ctx, &idv1.ApproveQrLoginRequest{
		ChallengeId:            startResp.ChallengeId,
		SelectedNumber:         startResp.ExpectedNumber,
		ApproverDeviceId:       deviceID.String(),
		DeviceSignatureEd25519: make([]byte, ed25519.SignatureSize),
		Approve:                true,
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for invalid sig, got %v", err)
	}

	// 4. Valid signature + expected number approves challenge
	sig := ed25519.Sign(priv, QRApprovalMessage(startResp.ChallengeId, startResp.ExpectedNumber, true))
	approveResp, err := svc.ApproveQrLogin(ctx, &idv1.ApproveQrLoginRequest{
		ChallengeId:            startResp.ChallengeId,
		SelectedNumber:         startResp.ExpectedNumber,
		ApproverDeviceId:       deviceID.String(),
		DeviceSignatureEd25519: sig,
		Approve:                true,
	})
	if err != nil || !approveResp.Approved {
		t.Fatalf("ApproveQrLogin failed: resp=%+v err=%v", approveResp, err)
	}

	if err := <-pollDone; err != nil {
		t.Fatalf("PollQrLogin error: %v", err)
	}
	if len(pollStream.sent) < 2 {
		t.Fatalf("expected PENDING + APPROVED updates, got %d", len(pollStream.sent))
	}
	last := pollStream.sent[len(pollStream.sent)-1].GetStatus()
	if last.GetState() != idv1.QrLoginState_QR_LOGIN_STATE_APPROVED || last.GetAuthorizationCode() != "issued-auth-code" {
		t.Fatalf("unexpected final qr status: %+v", last)
	}

	// 5. IssueOfflinePassport with AuthPrincipal in context
	authCtx := oxwaldauth.WithPrincipal(ctx, &oxwaldauth.AuthPrincipal{
		UserID:   userID.String(),
		DeviceID: deviceID.String(),
		AppID:    "oxwald-desktop",
		AppTier:  oxwaldauth.TierEcosystem,
		Email:    "alice@oxwald.ru",
		Scopes:   []string{"openid"},
	})
	passResp, err := svc.IssueOfflinePassport(authCtx, &idv1.IssueOfflinePassportRequest{})
	if err != nil {
		t.Fatalf("IssueOfflinePassport: %v", err)
	}
	if err := passports.Verify(ctx, passResp.GetPassport()); err != nil {
		t.Fatalf("Verify issued passport: %v", err)
	}

	// 6. SubscribeRevocations streaming
	subCtx, subCancel := context.WithCancel(authCtx)
	revStream := &mockServerStream[*idv1.SubscribeRevocationsResponse]{ctx: subCtx}
	revDone := make(chan error, 1)
	go func() {
		revDone <- svc.SubscribeRevocations(&idv1.SubscribeRevocationsRequest{
			Since: timestamppb.New(time.Now().Add(-time.Minute)),
		}, revStream)
	}()
	time.Sleep(30 * time.Millisecond)
	hub.RevokeDevice(uuid.NewString(), uuid.NewString(), "other_user")
	hub.RevokeDevice(userID.String(), deviceID.String(), "test_revoke")
	time.Sleep(30 * time.Millisecond)
	subCancel()
	<-revDone
	if len(revStream.sent) != 1 || revStream.sent[0].GetEvent().GetDeviceId() != deviceID.String() {
		t.Fatalf("expected 1 revocation event, got %+v", revStream.sent)
	}
}

func TestWebAuthnManagerBeginCeremonies(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryWebAuthnStore()
	mgr, err := NewWebAuthnManager("oxwald.ru", "OxwaldPass", []string{"https://oxwald.ru"}, store)
	if err != nil {
		t.Fatalf("NewWebAuthnManager: %v", err)
	}

	user := &WebAuthnUser{
		ID:          uuid.New(),
		Username:    "alice",
		DisplayName: "Alice",
	}

	regSess, creation, err := mgr.BeginRegistration(ctx, user)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if regSess == "" || creation == nil || creation.Response.RelyingParty.ID != "oxwald.ru" {
		t.Fatalf("unexpected registration creation: %+v", creation)
	}

	// BeginLogin without credentials fails
	if _, _, err := mgr.BeginLogin(ctx, user); !errors.Is(err, ErrWebAuthnCredentialMissing) {
		t.Fatalf("expected ErrWebAuthnCredentialMissing, got %v", err)
	}

	// Save a credential and verify BeginLogin succeeds
	credRec := WebAuthnCredentialRecord{
		ID:           uuid.New(),
		UserID:       user.ID,
		CredentialID: []byte("cred-1"),
		PublicKey:    []byte("pub-1"),
		SignCount:    1,
		Name:         "YubiKey",
		CreatedAt:    time.Now().UTC(),
	}
	_ = store.SaveCredential(ctx, credRec)

	loginSess, assertion, err := mgr.BeginLogin(ctx, user)
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if loginSess == "" || assertion == nil || len(assertion.Response.AllowedCredentials) != 1 {
		t.Fatalf("unexpected assertion: %+v", assertion)
	}

	list, err := mgr.ListCredentials(ctx, user.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCredentials: len=%d err=%v", len(list), err)
	}
	if err := mgr.DeleteCredential(ctx, user.ID, credRec.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
}
