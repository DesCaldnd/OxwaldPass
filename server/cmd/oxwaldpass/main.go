package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	oxwaldauth "github.com/DesCaldnd/OxwaldApi/go/auth"
	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	pulsev1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/pulse/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/devices"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/groups"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/pulse"
	"github.com/DesCaldnd/OxwaldPass/server/internal/registration"
	"github.com/DesCaldnd/OxwaldPass/server/internal/storage"
	"github.com/DesCaldnd/OxwaldPass/server/internal/users"
	"github.com/DesCaldnd/OxwaldPass/server/internal/vault"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

var anonymousGRPCMethods = map[string]bool{
	idv1.AuthService_StartQrLogin_FullMethodName: true,
	idv1.AuthService_PollQrLogin_FullMethodName:  true,
}

// Set by the release build.
var releaseRevision, releaseVersion string

type callerChecker func(ctx context.Context, userID, sessionID uuid.UUID, appID string) (bool, error)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cmd, rest, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "serve":
		err = runServe(ctx)
	case "migrate":
		err = runMigrate(ctx)
	case "bootstrap-owner":
		err = runBootstrapOwner(ctx, rest)
	case "healthcheck":
		err = runHealthcheck(ctx, rest)
	case "reconcile-release":
		err = runReconcileRelease(ctx, rest)
	case "reconcile-ibook-release-notices":
		err = runReconcileIBookReleaseNotices(ctx, rest)
	}

	if err != nil {
		slog.Error("command failed", "command", cmd, "error", err)
		os.Exit(1)
	}
}

func parseCLIArgs(args []string) (string, []string, error) {
	if len(args) == 0 {
		return "serve", nil, nil
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	switch cmd {
	case "serve", "migrate", "bootstrap-owner", "healthcheck", "reconcile-release", "reconcile-ibook-release-notices":
		return cmd, args[1:], nil
	default:
		return "", nil, fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runServe(ctx context.Context) error {
	if releaseRevision != "" && !revisionPattern.MatchString(releaseRevision) {
		return errors.New("invalid server build revision")
	}
	if _, ok := stableVersion(releaseVersion); releaseVersion != "" && (!ok || releaseRevision == "") {
		return errors.New("invalid server build release version")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	releasePushClient, err := configuredReleasePushClient(ctx, cfg)
	if err != nil {
		return fmt.Errorf("init release push: %w", err)
	}
	releaseTrust, err := apps.ParseReleaseTrust(cfg.AppReleaseTrustJSON)
	if err != nil {
		return err
	}

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	if err := ensureBuiltinPassApp(ctx, pool, cfg.IssuerURL); err != nil {
		return fmt.Errorf("ensure builtin oxwald-pass app: %w", err)
	}

	blobStore, err := storage.NewLocalHDDStore(cfg.HDDStorageDir)
	if err != nil {
		return fmt.Errorf("init hdd blob store: %w", err)
	}

	keyMgr := auth.NewKeyManager(auth.NewPGSigningKeyStore(pool, cfg.SigningKeySeed))
	if err := keyMgr.LoadOrInit(ctx); err != nil {
		return fmt.Errorf("load or init signing keys: %w", err)
	}

	jwtMgr := auth.NewJWTManager(keyMgr, cfg.IssuerURL, cfg.AccessTokenTTL())
	passportMgr := auth.NewPassportManager(keyMgr, cfg.OfflinePassportDuration())
	revocations := auth.NewRevocationHub(64)

	oidcStore := oidc.NewPGStore(pool)
	oidcProvider := oidc.NewProvider(oidc.Config{
		IssuerURL:            cfg.IssuerURL,
		ReleaseRevision:      releaseRevision,
		AccessTokenTTL:       cfg.AccessTokenTTL(),
		SessionSlidingWindow: cfg.SessionSlidingDuration(),
	}, oidcStore, keyMgr, jwtMgr, revocations)

	qrCodeIssuer := func(ctx context.Context, ch auth.QRChallenge, userID, deviceID uuid.UUID) (string, string, error) {
		if ch.CodeChallenge != "" && ch.RedirectURI != "" {
			code, err := oidcProvider.IssueAuthorizationCode(ctx, oidc.AuthorizeInput{
				ClientID:            ch.AppID,
				UserID:              userID,
				DeviceID:            &deviceID,
				RedirectURI:         ch.RedirectURI,
				Scopes:              ch.Scopes,
				CodeChallenge:       ch.CodeChallenge,
				CodeChallengeMethod: "S256",
			})
			if err != nil {
				return "", "", err
			}
			return code, ch.RedirectURI, nil
		}
		code, err := auth.RandomToken(32)
		return code, ch.RedirectURI, err
	}
	qrMgr := auth.NewQRManager(auth.NewPGQRStore(pool), qrCodeIssuer)

	regSvc := registration.NewService(registration.NewPGStore(pool))
	usersSvc := users.NewService(users.NewPGStore(pool))
	groupsSvc := groups.NewService(
		groups.NewPGStore(pool),
		groups.WithIssuerURL(cfg.IssuerURL),
		groups.WithOnMemberRemoved(func(_ context.Context, ev groups.MembershipEvent) {
			revocations.RevokeGroupMembership(ev.UserID, ev.GroupID, ev.Reason)
		}),
	)

	deviceSigner := func(payload []byte) ([]byte, string) {
		k, err := keyMgr.ActiveKey()
		if err != nil {
			return nil, ""
		}
		return ed25519.Sign(k.PrivateKey, payload), k.KID
	}
	devicesSvc := devices.NewService(
		devices.NewPGStore(pool),
		deviceSigner,
		devices.WithOnDeviceRevoked(func(_ context.Context, userID, deviceID, reason string) {
			revocations.RevokeDevice(userID, deviceID, reason)
		}),
	)

	appsStore := apps.NewPGStore(pool)

	pulseStore := pulse.NewPGStore(pool)
	pulsePruner := pulse.NewPruner(pulseStore, pulse.QuotaDefaults{
		GlobalBytes: cfg.PulseDefaultGlobalBytes(),
		AppBytes:    cfg.PulseDefaultAppBytes(),
		UserBytes:   cfg.PulseDefaultUserBytes(),
	}, pulse.DefaultPruneInterval)
	prunerCtx, cancelPruner := context.WithCancel(ctx)
	defer cancelPruner()
	go pulsePruner.Start(prunerCtx)

	pulseSvc := pulse.NewService(pulseStore, pulsePruner)
	vaultSvc := vault.NewService(
		vault.NewPGStore(pool),
		blobStore,
		vault.WithUserQuotaBytes(cfg.VaultDefaultUserBytes()),
	)

	ecoStore := ecosystem.NewPGStore(pool)
	ntfyClient := ecosystem.NewNtfyClient(cfg.NtfyURL, nil)
	notifyBotFallback := ecosystem.NewNotifyBotFallback(cfg.NotifyBotURL, ecosystem.DefaultFallbackTimeout, nil)
	defer notifyBotFallback.Close()

	adapter := newWebAdapter(
		pool,
		cfg,
		jwtMgr,
		revocations,
		oidcStore,
		oidcProvider,
		regSvc,
		appsStore,
		pulseStore,
		pulsePruner,
	)
	notifySvc := ecosystem.NewNotifyService(
		ecoStore,
		ecosystem.WithNtfyClient(ntfyClient),
		ecosystem.WithReleasePushClient(releasePushClient),
		ecosystem.WithNotifyBotFallback(notifyBotFallback),
		ecosystem.WithNotifyActionDispatcher(registrationReviewDispatcher(adapter)),
	)
	adapter.registrationNotify = notifySvc
	appsSvc := apps.NewService(
		appsStore,
		apps.WithBlobStore(blobStore, cfg.IssuerURL+"/releases"),
		apps.WithReleaseTrust(releaseTrust, func(ctx context.Context) bool {
			caller, ok := ecosystem.CallerFromContext(ctx)
			return ok && caller.IsOwner
		}),
		apps.WithReleaseNoticeDelivery(releaseNoticeDelivery(notifySvc)),
	)
	activitySvc := ecosystem.NewActivityService(ecoStore)
	actionSvc := ecosystem.NewActionService(ecoStore, ecosystem.WithActionNotifyService(notifySvc))

	if err := adapter.configurePasskeys(); err != nil {
		return fmt.Errorf("init passkeys: %w", err)
	}
	authGRPC := auth.NewGRPCService(qrMgr, passportMgr, adapter, revocations)

	webHandler, err := web.NewHandler(web.Dependencies{
		Auth:       adapter,
		Admin:      adapter,
		Pulse:      adapter,
		VaultUsage: adapter,
		Readiness:  adapter,
		IssuerURL:  cfg.IssuerURL,
		PulseURL:   cfg.PulseURL,
	})
	if err != nil {
		return fmt.Errorf("init web handler: %w", err)
	}

	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(grpcUnaryAuthInterceptor(jwtMgr, adapter.checkActiveCaller)),
		grpc.ChainStreamInterceptor(grpcStreamAuthInterceptor(jwtMgr, adapter.checkActiveCaller, revocations)),
	)
	idv1.RegisterAuthServiceServer(grpcServer, authGRPC)
	idv1.RegisterUserServiceServer(grpcServer, usersSvc)
	idv1.RegisterGroupsServiceServer(grpcServer, groupsSvc)
	idv1.RegisterDevicesServiceServer(grpcServer, devicesSvc)
	idv1.RegisterAppsServiceServer(grpcServer, appsSvc)
	idv1.RegisterVaultServiceServer(grpcServer, vaultSvc)
	pulsev1.RegisterPulseIngestServiceServer(grpcServer, pulseSvc)
	pulsev1.RegisterPulseQueryServiceServer(grpcServer, pulseSvc)
	ecosystemv1.RegisterNotifyServiceServer(grpcServer, notifySvc)
	ecosystemv1.RegisterActivityServiceServer(grpcServer, activitySvc)
	ecosystemv1.RegisterActionServiceServer(grpcServer, actionSvc)

	httpMux := buildHTTPMux(oidcProvider, webHandler, adapter.HandleAuthorize)
	httpMux.HandleFunc("POST "+nativeDeviceBindPath, adapter.serveNativeDeviceBinding)
	publishers, err := parseConfiguredGitHubPublishers(cfg.GitHubReleasePublishersJSON, cfg.IssuerURL)
	if err != nil {
		return err
	}
	for _, target := range publishers {
		publisher := newIBookGitHubPublisher(pool, appsSvc.PublishConfiguredGitHubRelease)
		publisher.target = &target
		publisher.register(httpMux)
	}
	if cfg.IssuerURL == publicIssuer {
		newIBookGitHubPublisher(pool, appsSvc.PublishIBookGitHubRelease).register(httpMux)
	}
	rootHandler := newH2CHandler(grpcServer, httpMux)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           rootHandler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	if releaseVersion != "" && cfg.IssuerURL == publicIssuer {
		go announcePassAndroidRelease(ctx, appsStore, notifySvc)
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("OxwaldPass server listening", "addr", cfg.ListenAddr, "issuer", cfg.IssuerURL, "pulse", cfg.PulseURL)
		if serveErr := httpServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		slog.Info("shutting down OxwaldPass server")
		cancelPruner()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			slog.Warn("http shutdown error", "error", err)
		}
		grpcServer.GracefulStop()
		return <-errCh
	}
}

func buildHTTPMux(oidcProvider *oidc.Provider, webHandler *web.Handler, authorizeHandler http.HandlerFunc) *http.ServeMux {
	mux := http.NewServeMux()
	if oidcProvider != nil {
		oidcProvider.RegisterRoutes(mux, "/pass")
	}
	if authorizeHandler != nil {
		mux.HandleFunc("GET /pass/authorize", authorizeHandler)
	}
	if webHandler != nil {
		webHandler.RegisterRoutes(mux)
	}
	return mux
}

// newRootHandler routes HTTP/2 application/grpc requests to grpcHandler and all other traffic to httpHandler.
func newRootHandler(grpcHandler http.Handler, httpHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcHandler.ServeHTTP(w, r)
			return
		}
		httpHandler.ServeHTTP(w, r)
	})
}

// newH2CHandler multiplexes HTTP/1.1, HTTP/2 web traffic, and gRPC (h2c) on a single port.
func newH2CHandler(grpcHandler http.Handler, httpHandler http.Handler) http.Handler {
	return h2c.NewHandler(newRootHandler(grpcHandler, httpHandler), &http2.Server{})
}

func grpcUnaryAuthInterceptor(jwtMgr *auth.JWTManager, checkCaller callerChecker) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		enriched, err := authenticateGRPCContext(ctx, info.FullMethod, jwtMgr, checkCaller)
		if err != nil {
			return nil, err
		}
		return handler(enriched, req)
	}
}

func grpcStreamAuthInterceptor(jwtMgr *auth.JWTManager, checkCaller callerChecker, revocations *auth.RevocationHub) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		since := time.Now().UTC()
		enriched, err := authenticateGRPCContext(ss.Context(), info.FullMethod, jwtMgr, checkCaller)
		if err != nil {
			return err
		}
		if principal, ok := oxwaldauth.FromContext(enriched); ok && revocations != nil {
			ctx, cancel := context.WithCancel(enriched)
			defer cancel()
			events, unsubscribe := revocations.Subscribe(nil, &since)
			defer unsubscribe()
			go cancelOnCallerRevocation(ctx, cancel, principal, events)
			enriched = ctx
		}
		return handler(srv, &wrappedServerStream{ServerStream: ss, ctx: enriched})
	}
}

func cancelOnCallerRevocation(ctx context.Context, cancel context.CancelFunc, p *oxwaldauth.AuthPrincipal, events <-chan *idv1.RevocationEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, open := <-events:
			if !open {
				return
			}
			if event.GetUserId() != p.UserID {
				continue
			}
			switch event.GetKind() {
			case idv1.RevocationKind_REVOCATION_KIND_USER:
				cancel()
				return
			case idv1.RevocationKind_REVOCATION_KIND_DEVICE:
				if p.DeviceID != "" && event.GetDeviceId() == p.DeviceID {
					cancel()
					return
				}
			case idv1.RevocationKind_REVOCATION_KIND_SESSION:
				if p.SessionID != "" && event.GetSessionId() == p.SessionID {
					cancel()
					return
				}
			}
		}
	}
}

type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedServerStream) Context() context.Context {
	return w.ctx
}

func (w *wrappedServerStream) SendMsg(message any) error {
	if err := w.ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	return w.ServerStream.SendMsg(message)
}

func (w *wrappedServerStream) RecvMsg(message any) error {
	if err := w.ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if err := w.ServerStream.RecvMsg(message); err != nil {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	return nil
}

func authenticateGRPCContext(ctx context.Context, fullMethod string, jwtMgr *auth.JWTManager, checkCaller callerChecker) (context.Context, error) {
	rawToken := extractBearerFromGRPCMetadata(ctx)
	if rawToken == "" {
		if anonymousGRPCMethods[fullMethod] {
			return ctx, nil
		}
		return nil, status.Error(codes.Unauthenticated, "missing bearer token")
	}

	if jwtMgr == nil {
		return nil, status.Error(codes.Internal, "jwt verifier not configured")
	}
	claims, err := jwtMgr.VerifyAccessToken(ctx, rawToken)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid access token: %v", err)
	}
	tier := oxwaldauth.ParseAppTier(claims.AppTier)
	if !anonymousGRPCMethods[fullMethod] && tier != oxwaldauth.TierEcosystem {
		return nil, status.Error(codes.PermissionDenied, "ecosystem access token required")
	}

	appID := claims.Azp
	if appID == "" {
		appID = claims.Audience
	}
	uid, userErr := uuid.Parse(claims.Subject)
	owner := false
	if !anonymousGRPCMethods[fullMethod] && checkCaller != nil {
		sid, sessionErr := uuid.Parse(claims.SessionID)
		if userErr != nil || sessionErr != nil || appID == "" {
			return nil, status.Error(codes.Unauthenticated, "invalid session claims")
		}
		owner, err = checkCaller(ctx, uid, sid, appID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.Unauthenticated, "session no longer active")
		}
		if err != nil {
			return nil, status.Error(codes.Unavailable, "session verification unavailable")
		}
	}
	teams := make(map[string]oxwaldauth.Role, len(claims.Teams))
	for id, role := range claims.Teams {
		teams[id] = oxwaldauth.ParseRole(role)
	}
	principal := &oxwaldauth.AuthPrincipal{
		UserID:    claims.Subject,
		DeviceID:  claims.DeviceID,
		SessionID: claims.SessionID,
		AppID:     appID,
		AppTier:   tier,
		Email:     claims.Email,
		FamilyID:  claims.FamilyID,
		Teams:     teams,
		Scopes:    strings.Fields(claims.Scope),
	}
	ctx = oxwaldauth.WithPrincipal(ctx, principal)

	if userErr == nil {
		var did uuid.UUID
		if claims.DeviceID != "" {
			did, _ = uuid.Parse(claims.DeviceID)
		}
		ctx = pulse.WithCaller(ctx, pulse.Caller{
			UserID:   uid,
			AppID:    appID,
			DeviceID: did,
			Tier:     string(tier),
			IsOwner:  owner,
		})
		ctx = vault.WithCaller(ctx, vault.Caller{
			UserID:  uid,
			AppID:   appID,
			Tier:    string(tier),
			IsOwner: owner,
		})
		ctx = ecosystem.WithCaller(ctx, ecosystem.Caller{
			UserID:   uid,
			AppID:    appID,
			DeviceID: did,
			Tier:     string(tier),
			IsOwner:  owner,
		})
	}

	return ctx, nil
}

func extractBearerFromGRPCMetadata(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	for _, val := range md.Get("authorization") {
		trimmed := strings.TrimSpace(val)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
			return strings.TrimSpace(trimmed[7:])
		}
	}
	return ""
}

func runMigrate(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	slog.Info("migrations applied successfully")
	return nil
}

type bootstrapOwnerOptions struct {
	Username    string
	Email       string
	DisplayName string
	Password    string
}

func parseBootstrapOwnerFlags(args []string, lookup func(string) (string, bool)) (bootstrapOwnerOptions, error) {
	getenv := func(k string) string {
		if lookup == nil {
			return ""
		}
		v, _ := lookup(k)
		return strings.TrimSpace(v)
	}

	fs := flag.NewFlagSet("bootstrap-owner", flag.ContinueOnError)
	var opts bootstrapOwnerOptions
	fs.StringVar(&opts.Username, "username", getenv("OWNER_USERNAME"), "Owner username (or OWNER_USERNAME)")
	fs.StringVar(&opts.Email, "email", getenv("OWNER_EMAIL"), "Owner email (or OWNER_EMAIL)")
	fs.StringVar(&opts.DisplayName, "display-name", getenv("OWNER_DISPLAY_NAME"), "Owner display name (or OWNER_DISPLAY_NAME)")
	fs.StringVar(&opts.Password, "password", getenv("OWNER_PASSWORD"), "Owner password (or OWNER_PASSWORD)")

	if err := fs.Parse(args); err != nil {
		return bootstrapOwnerOptions{}, err
	}
	opts.Username = strings.TrimSpace(opts.Username)
	opts.Email = strings.TrimSpace(strings.ToLower(opts.Email))
	opts.DisplayName = strings.TrimSpace(opts.DisplayName)
	if opts.DisplayName == "" {
		opts.DisplayName = opts.Username
	}
	if opts.Username == "" || opts.Email == "" || opts.Password == "" {
		return bootstrapOwnerOptions{}, errors.New("username, email, and password are required (via flags or OWNER_USERNAME, OWNER_EMAIL, OWNER_PASSWORD)")
	}
	return opts, nil
}

func runBootstrapOwner(ctx context.Context, args []string) error {
	opts, err := parseBootstrapOwnerFlags(args, os.LookupEnv)
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}

	id, created, err := upsertOwnerUser(ctx, pool, opts)
	if err != nil {
		return err
	}
	if created {
		slog.Info("created initial owner user", "user_id", id.String(), "username", opts.Username, "email", opts.Email)
	} else {
		slog.Info("owner user already exists; ensured owner privileges", "user_id", id.String(), "username", opts.Username, "email", opts.Email)
	}
	return nil
}

func upsertOwnerUser(ctx context.Context, pool *pgxpool.Pool, opts bootstrapOwnerOptions) (uuid.UUID, bool, error) {
	hash, err := auth.HashPassword(opts.Password)
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("hash owner password: %w", err)
	}

	var existingID uuid.UUID
	err = pool.QueryRow(ctx, `SELECT id FROM users WHERE username = $1 OR email = $2 LIMIT 1`, opts.Username, opts.Email).Scan(&existingID)
	if err == nil {
		_, err = pool.Exec(ctx, `
UPDATE users
SET is_owner = TRUE,
    display_name = CASE WHEN display_name = '' THEN $2 ELSE display_name END,
    email_verified_at = COALESCE(email_verified_at, NOW())
WHERE id = $1`, existingID, opts.DisplayName)
		if err != nil {
			return uuid.Nil, false, fmt.Errorf("promote existing owner user: %w", err)
		}
		return existingID, false, nil
	}

	newID := db.NewUUIDv7()
	const insertSQL = `
INSERT INTO users (id, username, display_name, email, email_verified_at, password_hash, is_owner)
VALUES ($1, $2, $3, $4, NOW(), $5, TRUE)`
	if _, err := pool.Exec(ctx, insertSQL, newID, opts.Username, opts.DisplayName, opts.Email, hash); err != nil {
		return uuid.Nil, false, fmt.Errorf("insert owner user: %w", err)
	}
	return newID, true, nil
}

func parseHealthcheckURL(args []string, lookup func(string) (string, bool)) (string, error) {
	defURL := "http://127.0.0.1:8080/healthz"
	if lookup != nil {
		if v, ok := lookup("HEALTHCHECK_URL"); ok && strings.TrimSpace(v) != "" {
			defURL = strings.TrimSpace(v)
		}
	}
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	var target string
	fs.StringVar(&target, "url", defURL, "Healthcheck endpoint URL")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return strings.TrimSpace(target), nil
}

func runHealthcheck(ctx context.Context, args []string) error {
	target, err := parseHealthcheckURL(args, os.LookupEnv)
	if err != nil {
		return err
	}
	return doHealthcheck(ctx, &http.Client{Timeout: 5 * time.Second}, target)
}

func doHealthcheck(ctx context.Context, client *http.Client, target string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned status %d", resp.StatusCode)
	}
	return nil
}
