package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	oxwaldauth "github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/pulse"
	"github.com/DesCaldnd/OxwaldPass/server/internal/vault"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestParseCLIArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantCmd string
		wantErr bool
	}{
		{name: "default serve", args: nil, wantCmd: "serve"},
		{name: "explicit serve", args: []string{"serve"}, wantCmd: "serve"},
		{name: "migrate", args: []string{"migrate"}, wantCmd: "migrate"},
		{name: "bootstrap-owner", args: []string{"bootstrap-owner", "--username", "admin"}, wantCmd: "bootstrap-owner"},
		{name: "healthcheck", args: []string{"healthcheck"}, wantCmd: "healthcheck"},
		{name: "reconcile release", args: []string{"reconcile-release"}, wantCmd: "reconcile-release"},
		{name: "unknown", args: []string{"unknown-cmd"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd, _, err := parseCLIArgs(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cmd != tc.wantCmd {
				t.Fatalf("got cmd %q, want %q", cmd, tc.wantCmd)
			}
		})
	}
}

func TestParseBootstrapOwnerFlags(t *testing.T) {
	env := map[string]string{
		"OWNER_USERNAME": "ivan",
		"OWNER_EMAIL":    "IVAN@OXWALD.RU",
		"OWNER_PASSWORD": "super-secret-password",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	opts, err := parseBootstrapOwnerFlags(nil, lookup)
	if err != nil {
		t.Fatalf("unexpected error from env: %v", err)
	}
	if opts.Username != "ivan" || opts.Email != "ivan@oxwald.ru" || opts.DisplayName != "ivan" {
		t.Fatalf("unexpected opts from env: %+v", opts)
	}

	opts, err = parseBootstrapOwnerFlags([]string{
		"--username", "root",
		"--email", "root@oxwald.ru",
		"--display-name", "Oxwald Owner",
		"--password", "pass1234",
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error from flags: %v", err)
	}
	if opts.Username != "root" || opts.DisplayName != "Oxwald Owner" {
		t.Fatalf("unexpected opts from flags: %+v", opts)
	}

	if _, err := parseBootstrapOwnerFlags(nil, nil); err == nil {
		t.Fatalf("expected error when required fields are missing")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestParseHealthcheckURLAndRun(t *testing.T) {
	u, err := parseHealthcheckURL(nil, nil)
	if err != nil || u != "http://127.0.0.1:8080/healthz" {
		t.Fatalf("unexpected default url: %q err=%v", u, err)
	}

	u, err = parseHealthcheckURL(nil, func(k string) (string, bool) {
		if k == "HEALTHCHECK_URL" {
			return "http://127.0.0.1:9090/healthz", true
		}
		return "", false
	})
	if err != nil || u != "http://127.0.0.1:9090/healthz" {
		t.Fatalf("unexpected env url: %q err=%v", u, err)
	}

	okClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"status":"ok"}`)),
			}, nil
		}),
	}
	if err := doHealthcheck(context.Background(), okClient, "http://127.0.0.1:8080/healthz"); err != nil {
		t.Fatalf("expected healthcheck to succeed, got %v", err)
	}

	badClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Body:       io.NopCloser(strings.NewReader(`{"status":"not_ready"}`)),
			}, nil
		}),
	}
	if err := doHealthcheck(context.Background(), badClient, "http://127.0.0.1:8080/healthz"); err == nil {
		t.Fatalf("expected healthcheck to fail on 503")
	}
}

func TestAuthenticateGRPCContext(t *testing.T) {
	keyMgr := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keyMgr.LoadOrInit(context.Background()); err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	jwtMgr := auth.NewJWTManager(keyMgr, "https://oxwald.ru/pass", 15*time.Minute)

	// Anonymous allowed on StartQrLogin / PollQrLogin.
	if _, err := authenticateGRPCContext(context.Background(), idv1.AuthService_StartQrLogin_FullMethodName, jwtMgr, nil); err != nil {
		t.Fatalf("StartQrLogin should allow anonymous: %v", err)
	}
	if _, err := authenticateGRPCContext(context.Background(), idv1.AuthService_PollQrLogin_FullMethodName, jwtMgr, nil); err != nil {
		t.Fatalf("PollQrLogin should allow anonymous: %v", err)
	}

	// Protected method without token -> Unauthenticated.
	if _, err := authenticateGRPCContext(context.Background(), idv1.UserService_GetMyProfile_FullMethodName, jwtMgr, nil); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// Valid JWT populates oxwaldapi/go/auth, pulse, vault, and ecosystem contexts.
	uid := uuid.New()
	did := uuid.New()
	token, err := jwtMgr.SignAccessToken(auth.Claims{
		Subject:   uid.String(),
		Email:     "owner@oxwald.ru",
		DeviceID:  did.String(),
		SessionID: uuid.NewString(),
		Audience:  "oxwald-flow",
		AppTier:   "ECOSYSTEM",
		FamilyID:  "fam-1",
		Teams:     map[string]string{"team-1": "OWNER"},
		Scope:     "openid profile pulse:write vault:write",
	})
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}

	inCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
	enriched, err := authenticateGRPCContext(inCtx, idv1.UserService_GetMyProfile_FullMethodName, jwtMgr, func(context.Context, uuid.UUID, uuid.UUID, string) (bool, error) {
		return true, nil
	})
	if err != nil {
		t.Fatalf("authenticateGRPCContext: %v", err)
	}

	principal, ok := oxwaldauth.FromContext(enriched)
	if !ok || principal.UserID != uid.String() || !principal.IsEcosystem() {
		t.Fatalf("unexpected principal: %+v ok=%v", principal, ok)
	}
	pc, ok := pulse.CallerFromContext(enriched)
	if !ok || pc.UserID != uid || pc.DeviceID != did || !pc.IsOwner {
		t.Fatalf("unexpected pulse caller: %+v ok=%v", pc, ok)
	}
	vc, ok := vault.CallerFromContext(enriched)
	if !ok || vc.UserID != uid || vc.AppID != "oxwald-flow" || !vc.IsOwner {
		t.Fatalf("unexpected vault caller: %+v ok=%v", vc, ok)
	}
	ec, ok := ecosystem.CallerFromContext(enriched)
	if !ok || ec.UserID != uid || ec.DeviceID != did || !ec.IsOwner {
		t.Fatalf("unexpected ecosystem caller: %+v ok=%v", ec, ok)
	}
}

func TestGRPCRejectsInactiveSessions(t *testing.T) {
	ctx := context.Background()
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewJWTManager(keys, "https://oxwald.ru/pass", 15*time.Minute)
	userID, sessionID := uuid.New(), uuid.New()
	token, err := tokens.SignAccessToken(auth.Claims{
		Subject: userID.String(), SessionID: sessionID.String(),
		Audience: builtinPassAppID, AppTier: oidc.TierEcosystem,
	})
	if err != nil {
		t.Fatal(err)
	}
	withToken := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	_, err = authenticateGRPCContext(withToken, idv1.UserService_GetMyProfile_FullMethodName, tokens,
		func(_ context.Context, user, session uuid.UUID, appID string) (bool, error) {
			if user != userID || session != sessionID || appID != builtinPassAppID {
				t.Fatalf("unexpected lookup user=%s session=%s app=%s", user, session, appID)
			}
			return false, pgx.ErrNoRows
		})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("inactive session token accepted: %v", err)
	}
}

func TestGRPCStreamRevocationsMatchCaller(t *testing.T) {
	principal := &oxwaldauth.AuthPrincipal{
		UserID: "user", SessionID: "session", DeviceID: "device",
	}
	for _, tt := range []struct {
		name   string
		event  *idv1.RevocationEvent
		cancel bool
	}{
		{"own session", &idv1.RevocationEvent{
			Kind: idv1.RevocationKind_REVOCATION_KIND_SESSION, UserId: "user", SessionId: "session",
		}, true},
		{"own device", &idv1.RevocationEvent{
			Kind: idv1.RevocationKind_REVOCATION_KIND_DEVICE, UserId: "user", DeviceId: "device",
		}, true},
		{"different device", &idv1.RevocationEvent{
			Kind: idv1.RevocationKind_REVOCATION_KIND_DEVICE, UserId: "user", DeviceId: "other",
		}, false},
		{"different user", &idv1.RevocationEvent{
			Kind: idv1.RevocationKind_REVOCATION_KIND_DEVICE, UserId: "other", DeviceId: "device",
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			events := make(chan *idv1.RevocationEvent, 1)
			events <- tt.event
			close(events)
			cancelOnCallerRevocation(ctx, cancel, principal, events)
			if (ctx.Err() != nil) != tt.cancel {
				t.Fatalf("cancellation mismatch: err=%v want canceled=%v", ctx.Err(), tt.cancel)
			}
		})
	}
}

func TestH2CRoutingMuxHealthzOIDCAndGRPC(t *testing.T) {
	keyMgr := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keyMgr.LoadOrInit(context.Background()); err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	jwtMgr := auth.NewJWTManager(keyMgr, "https://oxwald.ru/pass", 15*time.Minute)
	revocations := auth.NewRevocationHub(16)
	oidcProvider := oidc.NewProvider(oidc.Config{
		IssuerURL: "https://oxwald.ru/pass",
	}, oidc.NewMemoryStore(), keyMgr, jwtMgr, revocations)

	stubBackend := &stubWebBackend{}
	webHandler, err := web.NewHandler(web.Dependencies{
		Auth:      stubBackend,
		Admin:     stubBackend,
		Pulse:     stubBackend,
		IssuerURL: "https://oxwald.ru/pass",
		PulseURL:  "https://oxwald.ru/pulse",
	})
	if err != nil {
		t.Fatalf("web.NewHandler: %v", err)
	}

	grpcHits := 0
	mockGRPC := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grpcHits++
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
	})

	httpMux := buildHTTPMux(oidcProvider, webHandler, nil)
	root := newRootHandler(mockGRPC, httpMux)
	h2cHandler := newH2CHandler(mockGRPC, httpMux)

	// 1. /healthz over HTTP/1.1 via h2cHandler
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	h2cHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("/healthz body = %q, want ok", rec.Body.String())
	}

	// 2. OIDC Discovery over HTTP/1.1 via h2cHandler
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/pass/.well-known/openid-configuration", nil)
	h2cHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", rec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc["issuer"] != "https://oxwald.ru/pass" {
		t.Fatalf("discovery issuer = %v, want https://oxwald.ru/pass", doc["issuer"])
	}

	// 3. OIDC JWKS over HTTP/1.1 via h2cHandler
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/pass/.well-known/jwks.json", nil)
	h2cHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", rec.Code)
	}

	// 4. HTTP/2 + application/grpc routes to grpcHandler
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/oxwald.id.v1.AuthService/StartQrLogin", nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Header.Set("Content-Type", "application/grpc")
	root.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || grpcHits != 1 {
		t.Fatalf("expected gRPC routing hit=1 status=200, got hits=%d status=%d", grpcHits, rec.Code)
	}

	// 5. HTTP/2 + non-gRPC Content-Type routes to httpMux (not gRPC)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Header.Set("Content-Type", "application/json")
	root.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || grpcHits != 1 {
		t.Fatalf("expected HTTP/2 non-gRPC to hit httpMux (grpcHits=1), got hits=%d status=%d", grpcHits, rec.Code)
	}
}

type stubWebBackend struct{}

func (*stubWebBackend) AuthenticateToken(context.Context, string) (*web.User, string, error) {
	return nil, "", web.ErrUnauthorized
}
func (*stubWebBackend) Login(context.Context, web.LoginRequest) (*web.TokenPair, error) {
	return nil, web.ErrUnauthorized
}
func (*stubWebBackend) Register(context.Context, web.RegisterRequest) (*web.RegisterResult, error) {
	return nil, web.ErrRegistrationClosed
}
func (*stubWebBackend) GetRegistrationMode(context.Context) (web.RegistrationMode, error) {
	return web.ModeInviteOnly, nil
}
func (*stubWebBackend) ChangePassword(context.Context, string, string, string) error {
	return nil
}
func (*stubWebBackend) ChangeEmail(context.Context, string, string, string) error {
	return nil
}
func (*stubWebBackend) SetSessionReleasePushEndpoint(context.Context, string, string, string, string, string) error {
	return nil
}

func (*stubWebBackend) BindSessionDevice(context.Context, string, string, string) error {
	return nil
}
func (*stubWebBackend) SetupTOTP(context.Context, string) (*web.TOTPSetupResult, error) {
	return nil, web.ErrNotFound
}
func (*stubWebBackend) VerifyTOTP(context.Context, string, string) error  { return web.ErrNotFound }
func (*stubWebBackend) DisableTOTP(context.Context, string, string) error { return web.ErrNotFound }
func (*stubWebBackend) ListSessions(context.Context, string, string) ([]web.SessionInfo, error) {
	return nil, nil
}
func (*stubWebBackend) RevokeSession(context.Context, string, string) error     { return nil }
func (*stubWebBackend) RevokeAllSessions(context.Context, string, string) error { return nil }
func (*stubWebBackend) GetConsentChallenge(context.Context, string) (*web.ConsentChallenge, error) {
	return nil, web.ErrNotFound
}
func (*stubWebBackend) SubmitConsent(context.Context, web.ConsentDecision) (string, error) {
	return "", web.ErrNotFound
}
func (*stubWebBackend) LookupDeviceCode(context.Context, string) (*web.DeviceAuthInfo, error) {
	return nil, web.ErrDeviceCodeInvalid
}
func (*stubWebBackend) ApproveDeviceCode(context.Context, string, string, bool) error {
	return web.ErrDeviceCodeInvalid
}
func (*stubWebBackend) SetRegistrationMode(context.Context, web.RegistrationMode) error { return nil }
func (*stubWebBackend) ListInvites(context.Context) ([]web.Invite, error)               { return nil, nil }
func (*stubWebBackend) CreateInvite(context.Context, string, web.CreateInviteRequest) (*web.Invite, error) {
	return nil, nil
}
func (*stubWebBackend) RevokeInvite(context.Context, string) error { return nil }
func (*stubWebBackend) ListAccessRequests(context.Context) ([]web.AccessRequest, error) {
	return nil, nil
}
func (*stubWebBackend) ApproveAccessRequest(context.Context, string, string) error { return nil }
func (*stubWebBackend) RejectAccessRequest(context.Context, string, string) error  { return nil }
func (*stubWebBackend) ListPulseQuotas(context.Context) ([]web.PulseQuota, error)  { return nil, nil }
func (*stubWebBackend) UpdatePulseQuota(context.Context, web.UpdatePulseQuotaRequest) (*web.PulseQuota, error) {
	return nil, nil
}
func (*stubWebBackend) ListApps(context.Context) ([]web.AppManifestRecord, error) { return nil, nil }
func (*stubWebBackend) UpsertApp(context.Context, web.UpsertAppRequest) (*web.AppManifestRecord, error) {
	return nil, nil
}
func (*stubWebBackend) DeleteApp(context.Context, string) error { return nil }
func (*stubWebBackend) GetDashboard(context.Context, string, string) (*web.PulseDashboard, error) {
	return &web.PulseDashboard{Period: "7d"}, nil
}
