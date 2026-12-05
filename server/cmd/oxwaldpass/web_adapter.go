package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/pulse"
	"github.com/DesCaldnd/OxwaldPass/server/internal/registration"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
)

const builtinPassAppID = "oxwald-pass"

type pendingConsent struct {
	Challenge           web.ConsentChallenge
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAt           time.Time
	NativeUserID        string
	NativeSessionID     string
}

// webAdapter bridges internal/web interfaces and auth.PassportLookup to the concrete server services.
type webAdapter struct {
	pool                 *pgxpool.Pool
	cfg                  config.Config
	jwtMgr               *auth.JWTManager
	revocations          *auth.RevocationHub
	oidcStore            oidc.Store
	oidcProvider         *oidc.Provider
	regSvc               *registration.Service
	registrationNotify   *ecosystem.NotifyService
	appsStore            apps.Store
	pulseStore           pulse.Store
	pulsePruner          *pulse.Pruner
	passkeys             *auth.WebAuthnManager
	androidFingerprint   string
	ibookPasskeys        *webauthn.WebAuthn
	ibookFingerprint     string
	ibookPasskeyOrigin   string
	ibookPasskeyDecoyKey [32]byte
	nativeDeviceApps     map[string]nativeDeviceApp

	consentMu sync.Mutex
	consents  map[string]pendingConsent
}

var (
	_ web.Backend              = (*webAdapter)(nil)
	_ web.ReadinessChecker     = (*webAdapter)(nil)
	_ web.NativeConsentBackend = (*webAdapter)(nil)
	_ auth.PassportLookup      = (*webAdapter)(nil)
)

func newWebAdapter(
	pool *pgxpool.Pool,
	cfg config.Config,
	jwtMgr *auth.JWTManager,
	revocations *auth.RevocationHub,
	oidcStore oidc.Store,
	oidcProvider *oidc.Provider,
	regSvc *registration.Service,
	appsStore apps.Store,
	pulseStore pulse.Store,
	pulsePruner *pulse.Pruner,
) *webAdapter {
	return &webAdapter{
		pool:         pool,
		cfg:          cfg,
		jwtMgr:       jwtMgr,
		revocations:  revocations,
		oidcStore:    oidcStore,
		oidcProvider: oidcProvider,
		regSvc:       regSvc,
		appsStore:    appsStore,
		pulseStore:   pulseStore,
		pulsePruner:  pulsePruner,
		consents:     make(map[string]pendingConsent),
	}
}

// ensureBuiltinPassApp inserts the first-party oxwald-pass app record if it does not exist,
// ensuring web UI sessions always satisfy the sessions.app_id foreign key.
func ensureBuiltinPassApp(ctx context.Context, pool *pgxpool.Pool, issuerURL string) error {
	if pool == nil {
		return nil
	}
	manifest := map[string]any{
		"appId":     builtinPassAppID,
		"name":      "OxwaldPass",
		"accentHex": "#6C5CE7",
		"tier":      "APP_TIER_ECOSYSTEM",
		"homepage":  issuerURL,
	}
	manifestBytes, _ := json.Marshal(manifest)
	const q = `
INSERT INTO apps (app_id, tier, client_secret_hash, redirect_uris, allowed_scopes, manifest_json)
VALUES ($1, 'ECOSYSTEM', '', $2, $3, $4::jsonb)
ON CONFLICT (app_id) DO NOTHING`
	scopes := []string{
		"openid", "profile", "email", "offline_access",
		"pulse:read", "pulse:write", "devices:read", "devices:write",
		"vault:read", "vault:write", "groups:read", "groups:write",
		"notify:send", "actions:invoke",
	}
	_, err := pool.Exec(ctx, q, builtinPassAppID, []string{issuerURL + "/callback"}, scopes, string(manifestBytes))
	return err
}

// Ready implements web.ReadinessChecker.
func (a *webAdapter) Ready(ctx context.Context) error {
	if a.pool == nil {
		return errors.New("database pool not initialized")
	}
	return a.pool.Ping(ctx)
}

// ResolvePassportInput implements auth.PassportLookup.
func (a *webAdapter) ResolvePassportInput(ctx context.Context, userID, deviceID, appID string) (auth.PassportInput, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return auth.PassportInput{}, fmt.Errorf("invalid user_id: %w", err)
	}
	info, err := a.oidcStore.GetUserClaimsInfo(ctx, uid)
	if err != nil {
		return auth.PassportInput{}, err
	}
	teamIDs := make([]string, 0, len(info.Teams))
	for id := range info.Teams {
		teamIDs = append(teamIDs, id)
	}
	sort.Strings(teamIDs)

	tier := idv1.AppTier_APP_TIER_EXTERNAL
	var scopes []string
	if appID != "" && a.oidcStore != nil {
		if app, err := a.oidcStore.GetApp(ctx, appID); err == nil {
			if strings.EqualFold(app.Tier, oidc.TierEcosystem) {
				tier = idv1.AppTier_APP_TIER_ECOSYSTEM
			}
			scopes = append([]string(nil), app.AllowedScopes...)
		}
	}

	return auth.PassportInput{
		UserID:      userID,
		DeviceID:    deviceID,
		Email:       info.Email,
		DisplayName: info.DisplayName,
		FamilyID:    info.FamilyID,
		TeamIDs:     teamIDs,
		AppTier:     tier,
		Scopes:      scopes,
	}, nil
}

// HandleAuthorize handles GET /pass/authorize for OAuth 2.1 Authorization Code + PKCE flows,
// creating a consent challenge and redirecting the user to /pass/consent.
func (a *webAdapter) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	state := strings.TrimSpace(q.Get("state"))
	nonce := strings.TrimSpace(q.Get("nonce"))
	rawScope := strings.TrimSpace(q.Get("scope"))

	if responseType != "code" || clientID == "" || redirectURI == "" || codeChallenge == "" || codeChallengeMethod != "S256" {
		http.Error(w, "invalid authorization request: response_type=code, client_id, redirect_uri, and PKCE S256 are required", http.StatusBadRequest)
		return
	}

	app, err := a.oidcStore.GetApp(r.Context(), clientID)
	if err != nil {
		http.Error(w, "unknown client_id", http.StatusBadRequest)
		return
	}
	validRedirect := false
	for _, uri := range app.RedirectURIs {
		if uri == redirectURI {
			validRedirect = true
			break
		}
	}
	if !validRedirect {
		http.Error(w, "redirect_uri not registered", http.StatusBadRequest)
		return
	}

	var scopes []string
	if rawScope == "" {
		scopes = []string{"openid"}
	} else {
		scopes = strings.Fields(rawScope)
	}
	if err := oidc.ValidateScopesForTier(app.Tier, scopes); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	appName := app.AppID
	accentHex := "#6C5CE7"
	if a.appsStore != nil {
		if rec, err := a.appsStore.GetApp(r.Context(), app.AppID); err == nil && rec.Manifest != nil {
			if rec.Manifest.GetName() != "" {
				appName = rec.Manifest.GetName()
			}
			if rec.Manifest.GetAccentHex() != "" {
				accentHex = rec.Manifest.GetAccentHex()
			}
		}
	}

	challengeID := db.NewUUIDv7().String()
	a.consentMu.Lock()
	a.pruneExpiredConsentsLocked(time.Now().UTC())
	a.consents[challengeID] = pendingConsent{
		Challenge: web.ConsentChallenge{
			ChallengeID:     challengeID,
			ClientID:        app.AppID,
			AppName:         appName,
			AppTier:         web.AppTier(strings.ToUpper(app.Tier)),
			AccentHex:       accentHex,
			RedirectURI:     redirectURI,
			RequestedScopes: describeScopes(scopes),
			State:           state,
		},
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Nonce:               nonce,
		ExpiresAt:           time.Now().UTC().Add(10 * time.Minute),
	}
	a.consentMu.Unlock()

	http.Redirect(w, r, "/pass/consent?challenge="+url.QueryEscape(challengeID), http.StatusFound)
}

func (a *webAdapter) pruneExpiredConsentsLocked(now time.Time) {
	for id, c := range a.consents {
		if !now.Before(c.ExpiresAt) {
			delete(a.consents, id)
		}
	}
}

// --- web.AuthBackend ---

func (a *webAdapter) AuthenticateToken(ctx context.Context, accessToken string) (*web.User, string, error) {
	claims, err := a.jwtMgr.VerifyAccessToken(ctx, accessToken)
	if err != nil || claims.Audience != builtinPassAppID || claims.Azp != builtinPassAppID || claims.AppTier != oidc.TierEcosystem {
		return nil, "", web.ErrUnauthorized
	}
	uid, err := uuid.Parse(claims.Subject)
	if err != nil {
		return nil, "", web.ErrUnauthorized
	}
	sid, err := uuid.Parse(claims.SessionID)
	if err != nil {
		return nil, "", web.ErrUnauthorized
	}
	if _, err := a.checkActiveCaller(ctx, uid, sid, builtinPassAppID); err != nil {
		return nil, "", web.ErrUnauthorized
	}
	u, disabled, err := a.loadWebUser(ctx, uid)
	if err != nil || disabled {
		return nil, "", web.ErrUnauthorized
	}
	return u, claims.SessionID, nil
}

func (a *webAdapter) checkActiveCaller(ctx context.Context, userID, sessionID uuid.UUID, appID string) (bool, error) {
	const activeSession = `
SELECT u.is_owner
FROM sessions s
JOIN users u ON u.id = s.user_id AND u.disabled_at IS NULL
LEFT JOIN devices d ON d.id = s.device_id AND d.user_id = u.id AND d.revoked_at IS NULL
WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $3
  AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
  AND (s.device_id IS NULL OR d.id IS NOT NULL)`
	var owner bool
	err := a.pool.QueryRow(ctx, activeSession, sessionID, userID, appID).Scan(&owner)
	return owner, err
}

func (a *webAdapter) Login(ctx context.Context, req web.LoginRequest) (*web.TokenPair, error) {
	u, err := a.verifyWebCredentials(ctx, req.Identifier, req.Password, req.TOTPCode)
	if err != nil {
		return nil, err
	}
	var devID *uuid.UUID
	if parsed, err := uuid.Parse(strings.TrimSpace(req.DeviceID)); err == nil {
		devID = &parsed
	}
	return a.issueWebSessionTokens(ctx, uuid.MustParse(u.ID), *u, devID, req.IP, req.UserAgent)
}

func (a *webAdapter) verifyWebCredentials(ctx context.Context, identifier, password, totpCode string) (*web.User, error) {
	return verifyWebCredentialsWith(ctx, a.pool, identifier, password, totpCode, false)
}

type credentialQueries interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func verifyWebCredentialsWith(ctx context.Context, queries credentialQueries, identifier, password, totpCode string, hideMissingUser bool) (*web.User, error) {
	ident := strings.TrimSpace(identifier)
	if ident == "" || password == "" {
		return nil, web.ErrUnauthorized
	}

	const q = `
SELECT u.id, u.username::text, u.display_name, u.email::text, u.avatar_url,
       u.password_hash, u.is_owner, u.disabled_at, u.created_at,
       t.secret_enc, t.enabled_at, t.backup_codes_hashes
FROM users u
LEFT JOIN user_totp t ON t.user_id = u.id
WHERE u.username = $1 OR u.email = $1`

	var (
		uid          uuid.UUID
		u            web.User
		passwordHash string
		disabledAt   *time.Time
		totpSecret   []byte
		totpEnabled  *time.Time
		backupHashes []string
	)
	err := queries.QueryRow(ctx, q, ident).Scan(
		&uid, &u.Username, &u.DisplayName, &u.Email, &u.AvatarURL,
		&passwordHash, &u.IsOwner, &disabledAt, &u.CreatedAt,
		&totpSecret, &totpEnabled, &backupHashes,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if hideMissingUser {
				// Use the normal Argon2id cost for an unknown account as well.
				_, _ = auth.VerifyPassword(password, "$argon2id$v=19$m=65536,t=3,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
			}
			return nil, web.ErrUnauthorized
		}
		return nil, err
	}
	if disabledAt != nil {
		if hideMissingUser {
			_, _ = auth.VerifyPassword(password, passwordHash)
		}
		return nil, web.ErrForbidden
	}
	u.ID = uid.String()
	u.TOTPEnabled = totpEnabled != nil

	ok, err := auth.VerifyPassword(password, passwordHash)
	if err != nil || !ok {
		return nil, web.ErrUnauthorized
	}

	if totpEnabled != nil {
		code := strings.Join(strings.Fields(totpCode), "")
		if code == "" {
			return nil, web.ErrTOTPRequired
		}
		if !auth.VerifyTOTP(code, string(totpSecret)) {
			remaining, matched := auth.VerifyBackupCode(code, backupHashes)
			if !matched {
				return nil, web.ErrInvalidTOTP
			}
			tag, err := queries.Exec(ctx, `
UPDATE user_totp SET backup_codes_hashes = $2
WHERE user_id = $1 AND secret_enc = $3 AND backup_codes_hashes = $4 AND enabled_at IS NOT NULL`,
				uid, remaining, totpSecret, backupHashes)
			if err != nil {
				return nil, err
			}
			if tag.RowsAffected() == 0 {
				return nil, web.ErrInvalidTOTP
			}
		}
	}

	return &u, nil
}

func (a *webAdapter) Register(ctx context.Context, req web.RegisterRequest) (*web.RegisterResult, error) {
	mode, err := a.regSvc.GetMode(ctx)
	if err != nil {
		return nil, err
	}
	if mode == registration.ModeClosed {
		return nil, web.ErrRegistrationClosed
	}

	if mode == registration.ModeInviteOnly || strings.TrimSpace(req.InviteCode) != "" {
		u, err := a.regSvc.RegisterWithInvite(ctx, registration.RegisterWithInviteInput{
			InviteCodeOrToken: req.InviteCode,
			Username:          req.Username,
			Email:             req.Email,
			DisplayName:       req.DisplayName,
			Password:          req.Password,
		})
		if err != nil {
			return nil, mapRegistrationError(err)
		}
		wu := web.User{
			ID:          u.ID.String(),
			Username:    u.Username,
			DisplayName: u.DisplayName,
			Email:       u.Email,
			IsOwner:     u.IsOwner,
			CreatedAt:   u.CreatedAt,
		}
		tokens, err := a.issueWebSessionTokens(ctx, u.ID, wu, nil, "", "")
		if err != nil {
			return nil, err
		}
		return &web.RegisterResult{
			Status: "REGISTERED",
			User:   &wu,
			Tokens: tokens,
		}, nil
	}

	ar, err := a.regSvc.SubmitAccessRequest(ctx, registration.AccessRequestInput{
		Username:    req.Username,
		Email:       req.Email,
		DisplayName: req.DisplayName,
		Password:    req.Password,
		Note:        req.Note,
	})
	if err != nil {
		return nil, mapRegistrationError(err)
	}
	a.notifyRegistrationOwners(ctx, *ar)
	return &web.RegisterResult{
		Status:    "PENDING_APPROVAL",
		RequestID: ar.ID.String(),
		Message:   "Заявка на регистрацию отправлена и ожидает одобрения владельца.",
	}, nil
}

func (a *webAdapter) GetRegistrationMode(ctx context.Context) (web.RegistrationMode, error) {
	mode, err := a.regSvc.GetMode(ctx)
	if err != nil {
		return "", err
	}
	return web.RegistrationMode(mode), nil
}

func (a *webAdapter) SetupTOTP(ctx context.Context, userID string) (*web.TOTPSetupResult, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return nil, web.ErrInvalidInput
	}
	u, _, err := a.loadWebUser(ctx, uid)
	if err != nil {
		return nil, err
	}
	accountName := u.Email
	if accountName == "" {
		accountName = u.Username
	}
	setup, err := auth.GenerateTOTP("OxwaldPass", accountName)
	if err != nil {
		return nil, err
	}
	const q = `
INSERT INTO user_totp (user_id, secret_enc, enabled_at, backup_codes_hashes)
VALUES ($1, $2, NULL, $3)
ON CONFLICT (user_id) DO UPDATE
SET secret_enc = EXCLUDED.secret_enc,
    backup_codes_hashes = EXCLUDED.backup_codes_hashes
WHERE user_totp.enabled_at IS NULL`
	tag, err := a.pool.Exec(ctx, q, uid, []byte(setup.Secret), setup.BackupCodeHashes)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, web.ErrConflict
	}
	return &web.TOTPSetupResult{
		Secret:      setup.Secret,
		OTPAuthURL:  setup.URL,
		BackupCodes: setup.BackupCodes,
	}, nil
}

func (a *webAdapter) VerifyTOTP(ctx context.Context, userID, code string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.ErrInvalidInput
	}
	var secret []byte
	err = a.pool.QueryRow(ctx, `SELECT secret_enc FROM user_totp WHERE user_id = $1 AND enabled_at IS NULL`, uid).Scan(&secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return web.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !auth.VerifyTOTP(code, string(secret)) {
		return web.ErrInvalidTOTP
	}
	tag, err := a.pool.Exec(ctx, `
UPDATE user_totp SET enabled_at = NOW() WHERE user_id = $1 AND secret_enc = $2 AND enabled_at IS NULL`, uid, secret)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return web.ErrConflict
	}
	return nil
}

func (a *webAdapter) DisableTOTP(ctx context.Context, userID, code string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.ErrInvalidInput
	}
	var (
		secret       []byte
		backupHashes []string
	)
	err = a.pool.QueryRow(ctx, `SELECT secret_enc, backup_codes_hashes FROM user_totp WHERE user_id = $1`, uid).Scan(&secret, &backupHashes)
	if errors.Is(err, pgx.ErrNoRows) {
		return web.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !auth.VerifyTOTP(code, string(secret)) {
		if _, ok := auth.VerifyBackupCode(code, backupHashes); !ok {
			return web.ErrInvalidTOTP
		}
	}
	tag, err := a.pool.Exec(ctx, `DELETE FROM user_totp WHERE user_id = $1 AND secret_enc = $2`, uid, secret)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return web.ErrConflict
	}
	return nil
}

func (a *webAdapter) ListSessions(ctx context.Context, userID, currentSessionID string) ([]web.SessionInfo, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return nil, web.ErrInvalidInput
	}
	const q = `
SELECT s.id::text, s.user_id::text, COALESCE(s.device_id::text, ''), COALESCE(d.name, ''),
       s.app_id, COALESCE(host(s.ip), ''), s.geo_city, s.user_agent,
       s.sliding_expires_at, s.created_at
FROM sessions s
LEFT JOIN devices d ON d.id = s.device_id
WHERE s.user_id = $1 AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
ORDER BY s.last_refreshed_at DESC, s.created_at DESC`
	rows, err := a.pool.Query(ctx, q, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []web.SessionInfo
	for rows.Next() {
		var s web.SessionInfo
		if err := rows.Scan(
			&s.ID, &s.UserID, &s.DeviceID, &s.DeviceName,
			&s.AppID, &s.IP, &s.GeoCity, &s.UserAgent,
			&s.SlidingExpiresAt, &s.CreatedAt,
		); err != nil {
			return nil, err
		}
		s.Current = currentSessionID != "" && s.ID == currentSessionID
		out = append(out, s)
	}
	return out, rows.Err()
}

func (a *webAdapter) RevokeSession(ctx context.Context, userID, sessionID string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.ErrInvalidInput
	}
	sid, err := uuid.Parse(sessionID)
	if err != nil {
		return web.ErrInvalidInput
	}
	tag, err := a.pool.Exec(ctx, `
UPDATE sessions
SET revoked_at = NOW()
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, sid, uid)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return web.ErrNotFound
	}
	if a.revocations != nil {
		a.revocations.RevokeSession(userID, sessionID, "user_revoked")
	}
	return nil
}

func (a *webAdapter) RevokeAllSessions(ctx context.Context, userID, exceptSessionID string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.ErrInvalidInput
	}
	rows, err := a.pool.Query(ctx, `
UPDATE sessions
SET revoked_at = NOW()
WHERE user_id = $1 AND revoked_at IS NULL AND ($2 = '' OR id::text <> $2)
RETURNING id::text`, uid, strings.TrimSpace(exceptSessionID))
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return err
		}
		if a.revocations != nil {
			a.revocations.RevokeSession(userID, sid, "user_revoked_all")
		}
	}
	return rows.Err()
}

func (a *webAdapter) GetConsentChallenge(_ context.Context, challengeID string) (*web.ConsentChallenge, error) {
	a.consentMu.Lock()
	defer a.consentMu.Unlock()
	a.pruneExpiredConsentsLocked(time.Now().UTC())
	pc, ok := a.consents[challengeID]
	if !ok || pc.NativeSessionID != "" {
		return nil, web.ErrNotFound
	}
	cp := pc.Challenge
	return &cp, nil
}

func (a *webAdapter) SubmitConsent(ctx context.Context, decision web.ConsentDecision) (string, error) {
	a.consentMu.Lock()
	pc, ok := a.consents[decision.ChallengeID]
	ok = ok && pc.NativeSessionID == ""
	if ok {
		delete(a.consents, decision.ChallengeID)
	}
	a.consentMu.Unlock()
	if !ok || !time.Now().UTC().Before(pc.ExpiresAt) {
		return "", web.ErrNotFound
	}

	target, err := url.Parse(pc.Challenge.RedirectURI)
	if err != nil {
		return "", web.ErrInvalidInput
	}
	q := target.Query()
	if pc.Challenge.State != "" {
		q.Set("state", pc.Challenge.State)
	}
	if !decision.Approved {
		q.Set("error", "access_denied")
		target.RawQuery = q.Encode()
		return target.String(), nil
	}

	uid, err := uuid.Parse(decision.UserID)
	if err != nil {
		return "", web.ErrUnauthorized
	}
	scopes := decision.GrantedScopes
	if len(scopes) == 0 {
		for _, s := range pc.Challenge.RequestedScopes {
			scopes = append(scopes, s.Name)
		}
	}
	code, err := a.oidcProvider.IssueAuthorizationCode(ctx, oidc.AuthorizeInput{
		ClientID:            pc.Challenge.ClientID,
		UserID:              uid,
		RedirectURI:         pc.Challenge.RedirectURI,
		Scopes:              scopes,
		CodeChallenge:       pc.CodeChallenge,
		CodeChallengeMethod: pc.CodeChallengeMethod,
		Nonce:               pc.Nonce,
	})
	if err != nil {
		return "", fmt.Errorf("%w: %v", web.ErrInvalidInput, err)
	}
	q.Set("code", code)
	target.RawQuery = q.Encode()
	return target.String(), nil
}

func (a *webAdapter) LookupDeviceCode(ctx context.Context, userCode string) (*web.DeviceAuthInfo, error) {
	norm := normalizeDeviceUserCode(userCode)
	rec, err := a.oidcStore.GetDeviceCodeByUserCode(ctx, norm)
	if err != nil {
		return nil, web.ErrDeviceCodeInvalid
	}
	if !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, web.ErrDeviceCodeExpired
	}
	if rec.Status != oidc.DeviceStatusPending {
		return nil, web.ErrDeviceCodeInvalid
	}
	appName := rec.AppID
	appTier := web.TierExternal
	if app, err := a.oidcStore.GetApp(ctx, rec.AppID); err == nil {
		appTier = web.AppTier(strings.ToUpper(app.Tier))
	}
	if a.appsStore != nil {
		if appRec, err := a.appsStore.GetApp(ctx, rec.AppID); err == nil && appRec.Manifest != nil && appRec.Manifest.GetName() != "" {
			appName = appRec.Manifest.GetName()
		}
	}
	return &web.DeviceAuthInfo{
		UserCode:  rec.UserCode,
		ClientID:  rec.AppID,
		AppName:   appName,
		AppTier:   appTier,
		Scopes:    describeScopes(rec.Scopes),
		ExpiresAt: rec.ExpiresAt,
	}, nil
}

func (a *webAdapter) ApproveDeviceCode(ctx context.Context, userID, userCode string, approve bool) error {
	if !approve {
		if err := a.oidcProvider.DenyDeviceCode(ctx, userCode); err != nil {
			return web.ErrDeviceCodeInvalid
		}
		return nil
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.ErrUnauthorized
	}
	if err := a.oidcProvider.ApproveDeviceCode(ctx, userCode, uid, nil); err != nil {
		if errors.Is(err, oidc.ErrExpiredToken) {
			return web.ErrDeviceCodeExpired
		}
		return web.ErrDeviceCodeInvalid
	}
	return nil
}

// --- web.AdminBackend ---

func (a *webAdapter) SetRegistrationMode(ctx context.Context, mode web.RegistrationMode) error {
	if err := a.regSvc.SetMode(ctx, registration.Mode(mode)); err != nil {
		return mapRegistrationError(err)
	}
	return nil
}

func (a *webAdapter) ListInvites(ctx context.Context) ([]web.Invite, error) {
	invs, err := a.regSvc.ListInvites(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make([]web.Invite, 0, len(invs))
	for _, inv := range invs {
		out = append(out, a.mapInvite(inv))
	}
	return out, nil
}

func (a *webAdapter) CreateInvite(ctx context.Context, actorUserID string, req web.CreateInviteRequest) (*web.Invite, error) {
	actorID, err := uuid.Parse(actorUserID)
	if err != nil {
		return nil, web.ErrUnauthorized
	}
	var targetGroupID *uuid.UUID
	if strings.TrimSpace(req.TargetGroupID) != "" {
		gid, err := uuid.Parse(req.TargetGroupID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid target_group_id", web.ErrInvalidInput)
		}
		targetGroupID = &gid
	}
	var expiresAt time.Time
	if req.ExpiresInHours > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(req.ExpiresInHours) * time.Hour)
	}
	inv, err := a.regSvc.CreateInvite(ctx, registration.CreateInviteInput{
		CreatedBy:       actorID,
		TargetGroupType: req.TargetGroupType,
		TargetGroupID:   targetGroupID,
		TargetRole:      req.TargetRole,
		MaxUses:         req.MaxUses,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		return nil, mapRegistrationError(err)
	}
	mapped := a.mapInvite(*inv)
	return &mapped, nil
}

func (a *webAdapter) RevokeInvite(ctx context.Context, inviteID string) error {
	id, err := uuid.Parse(inviteID)
	if err != nil {
		return web.ErrInvalidInput
	}
	if err := a.regSvc.RevokeInvite(ctx, id); err != nil {
		return mapRegistrationError(err)
	}
	return nil
}

func (a *webAdapter) ListAccessRequests(ctx context.Context) ([]web.AccessRequest, error) {
	reqs, err := a.regSvc.ListAccessRequests(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]web.AccessRequest, 0, len(reqs))
	for _, r := range reqs {
		reviewedBy := ""
		if r.ReviewedBy != nil {
			reviewedBy = r.ReviewedBy.String()
		}
		out = append(out, web.AccessRequest{
			ID:          r.ID.String(),
			Username:    r.Username,
			Email:       r.Email,
			DisplayName: r.DisplayName,
			Note:        r.Note,
			Status:      r.Status,
			ReviewedBy:  reviewedBy,
			CreatedAt:   r.CreatedAt,
		})
	}
	return out, nil
}

func (a *webAdapter) ApproveAccessRequest(ctx context.Context, reviewerUserID, requestID string) error {
	rid, err := uuid.Parse(requestID)
	if err != nil {
		return web.ErrInvalidInput
	}
	revID, err := uuid.Parse(reviewerUserID)
	if err != nil {
		return web.ErrUnauthorized
	}
	_, err = a.regSvc.ApproveAccessRequest(ctx, rid, revID)
	return mapRegistrationError(err)
}

func (a *webAdapter) RejectAccessRequest(ctx context.Context, reviewerUserID, requestID string) error {
	rid, err := uuid.Parse(requestID)
	if err != nil {
		return web.ErrInvalidInput
	}
	revID, err := uuid.Parse(reviewerUserID)
	if err != nil {
		return web.ErrUnauthorized
	}
	return mapRegistrationError(a.regSvc.RejectAccessRequest(ctx, rid, revID))
}

func (a *webAdapter) ListPulseQuotas(ctx context.Context) ([]web.PulseQuota, error) {
	quotas, err := a.pulsePruner.GetQuotas(ctx)
	if err != nil {
		return nil, err
	}
	globalUsed, _ := a.pulseStore.GetGlobalUsageBytes(ctx)
	appUsages, _ := a.pulseStore.ListAppUsageBytes(ctx, "")
	userUsages, _ := a.pulseStore.ListUserUsageBytes(ctx)

	appUsageMap := make(map[string]int64, len(appUsages))
	for _, u := range appUsages {
		appUsageMap[u.ScopeID] = u.UsedBytes
	}
	userUsageMap := make(map[string]int64, len(userUsages))
	for _, u := range userUsages {
		userUsageMap[u.ScopeID] = u.UsedBytes
	}

	hasGlobal := false
	out := make([]web.PulseQuota, 0, len(quotas)+1)
	for _, q := range quotas {
		pq := web.PulseQuota{
			ScopeType: web.QuotaScopeType(q.ScopeType),
			ScopeID:   q.ScopeID,
			MaxBytes:  q.MaxBytes,
			UpdatedAt: q.UpdatedAt,
		}
		switch q.ScopeType {
		case pulse.ScopeGlobal:
			hasGlobal = true
			pq.Label = "Глобальная квота Pulse"
			pq.UsedBytes = globalUsed
		case pulse.ScopeApp:
			pq.Label = "Приложение: " + q.ScopeID
			pq.UsedBytes = appUsageMap[q.ScopeID]
		case pulse.ScopeUser:
			pq.Label = "Пользователь: " + q.ScopeID
			pq.UsedBytes = userUsageMap[q.ScopeID]
		}
		out = append(out, pq)
	}
	if !hasGlobal {
		out = append([]web.PulseQuota{{
			ScopeType: web.QuotaScopeGlobal,
			ScopeID:   pulse.GlobalScopeID,
			Label:     "Глобальная квота Pulse",
			UsedBytes: globalUsed,
			MaxBytes:  a.cfg.PulseDefaultGlobalBytes(),
		}}, out...)
	}
	return out, nil
}

func (a *webAdapter) UpdatePulseQuota(ctx context.Context, req web.UpdatePulseQuotaRequest) (*web.PulseQuota, error) {
	if err := a.pulsePruner.SetQuota(ctx, string(req.ScopeType), req.ScopeID, req.MaxBytes); err != nil {
		return nil, fmt.Errorf("%w: %v", web.ErrInvalidInput, err)
	}
	return &web.PulseQuota{
		ScopeType: req.ScopeType,
		ScopeID:   req.ScopeID,
		MaxBytes:  req.MaxBytes,
		UpdatedAt: time.Now().UTC(),
	}, nil
}

func (a *webAdapter) ListApps(ctx context.Context) ([]web.AppManifestRecord, error) {
	recs, err := a.appsStore.ListApps(ctx, idv1.AppTier_APP_TIER_UNSPECIFIED, idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED)
	if err != nil {
		return nil, err
	}
	out := make([]web.AppManifestRecord, 0, len(recs))
	for _, rec := range recs {
		out = append(out, mapAppRecord(rec))
	}
	return out, nil
}

func (a *webAdapter) UpsertApp(ctx context.Context, req web.UpsertAppRequest) (*web.AppManifestRecord, error) {
	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		return nil, fmt.Errorf("%w: app_id is required", web.ErrInvalidInput)
	}
	tier := idv1.AppTier_APP_TIER_EXTERNAL
	if req.Tier == web.TierEcosystem {
		tier = idv1.AppTier_APP_TIER_ECOSYSTEM
	}
	manifest := &idv1.AppManifest{
		AppId:     appID,
		Name:      strings.TrimSpace(req.Name),
		Tier:      tier,
		AccentHex: strings.TrimSpace(req.AccentHex),
	}
	if len(req.ManifestJSON) > 0 {
		_ = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(req.ManifestJSON, manifest)
		manifest.AppId = appID
		if strings.TrimSpace(req.Name) != "" {
			manifest.Name = strings.TrimSpace(req.Name)
		}
		if strings.TrimSpace(req.AccentHex) != "" {
			manifest.AccentHex = strings.TrimSpace(req.AccentHex)
		}
		manifest.Tier = tier
	}
	if manifest.Name == "" {
		manifest.Name = appID
	}

	saved, err := a.appsStore.UpsertApp(ctx, apps.AppRecord{
		AppID:         appID,
		Tier:          tier,
		RedirectURIs:  req.RedirectURIs,
		AllowedScopes: req.AllowedScopes,
		Manifest:      manifest,
	})
	if err != nil {
		return nil, err
	}
	mapped := mapAppRecord(saved)
	return &mapped, nil
}

func (a *webAdapter) DeleteApp(ctx context.Context, appID string) error {
	if err := a.appsStore.DeleteApp(ctx, appID); err != nil {
		if errors.Is(err, apps.ErrNotFound) {
			return web.ErrNotFound
		}
		return err
	}
	return nil
}

// --- web.PulseBackend ---

func (a *webAdapter) GetDashboard(ctx context.Context, userID, period string) (*web.PulseDashboard, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return nil, web.ErrUnauthorized
	}

	days := 7
	switch strings.ToLower(strings.TrimSpace(period)) {
	case "30d":
		days = 30
		period = "30d"
	case "90d":
		days = 90
		period = "90d"
	default:
		days = 7
		period = "7d"
	}

	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	from := today.AddDate(0, 0, -(days - 1))

	aggs, err := a.pulseStore.QueryDailyAggs(ctx, pulse.AggQueryFilter{
		UserID: uid,
		From:   from,
		To:     now,
	})
	if err != nil {
		return nil, err
	}

	// Load app metadata for display names and accent colors.
	appMeta := make(map[string]struct{ name, accent string })
	if appRecs, err := a.appsStore.ListApps(ctx, idv1.AppTier_APP_TIER_UNSPECIFIED, idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED); err == nil {
		for _, rec := range appRecs {
			name := rec.AppID
			accent := "#6C5CE7"
			if rec.Manifest != nil {
				if rec.Manifest.GetName() != "" {
					name = rec.Manifest.GetName()
				}
				if rec.Manifest.GetAccentHex() != "" {
					accent = rec.Manifest.GetAccentHex()
				}
			}
			appMeta[rec.AppID] = struct{ name, accent string }{name: name, accent: accent}
		}
	}

	var totalEvents int64
	appCounts := make(map[string]int64)
	dayAppCounts := make(map[string]map[string]int64)
	dayTotals := make(map[string]int64)
	var maxDayTotal int64

	for _, rec := range aggs {
		totalEvents += rec.CountVal
		appCounts[rec.AppID] += rec.CountVal
		dayKey := rec.Day.UTC().Format("2006-01-02")
		if dayAppCounts[dayKey] == nil {
			dayAppCounts[dayKey] = make(map[string]int64)
		}
		dayAppCounts[dayKey][rec.AppID] += rec.CountVal
		dayTotals[dayKey] += rec.CountVal
		if dayTotals[dayKey] > maxDayTotal {
			maxDayTotal = dayTotals[dayKey]
		}
	}

	// Build daily stacked bar series (up to 14 visible bars for readability).
	seriesDays := days
	if seriesDays > 14 {
		seriesDays = 14
	}
	seriesStart := today.AddDate(0, 0, -(seriesDays - 1))
	dailySeries := make([]web.PulseDailyPoint, 0, seriesDays)
	for i := 0; i < seriesDays; i++ {
		d := seriesStart.AddDate(0, 0, i)
		key := d.Format("2006-01-02")
		pt := web.PulseDailyPoint{
			Day:     key,
			Label:   d.Format("02.01"),
			IsToday: d.Equal(today),
		}
		if maxDayTotal > 0 {
			for appID, cnt := range dayAppCounts[key] {
				meta := appMeta[appID]
				if meta.name == "" {
					meta.name = appID
				}
				if meta.accent == "" {
					meta.accent = "#6C5CE7"
				}
				pt.Segments = append(pt.Segments, web.PulseDaySegment{
					AppID:     appID,
					AppName:   meta.name,
					AccentHex: meta.accent,
					Percent:   (float64(cnt) / float64(maxDayTotal)) * 100.0,
				})
			}
			sort.Slice(pt.Segments, func(i, j int) bool { return pt.Segments[i].AppID < pt.Segments[j].AppID })
		}
		dailySeries = append(dailySeries, pt)
	}

	userUsed, _ := a.pulseStore.GetUserUsageBytes(ctx, uid)
	appUsages, _ := a.pulseStore.ListAppUsageBytes(ctx, "")
	appBytesMap := make(map[string]int64, len(appUsages))
	for _, u := range appUsages {
		appBytesMap[u.ScopeID] = u.UsedBytes
	}

	appsBreakdown := make([]web.PulseAppBreakdown, 0, len(appCounts))
	for appID, cnt := range appCounts {
		meta := appMeta[appID]
		if meta.name == "" {
			meta.name = appID
		}
		if meta.accent == "" {
			meta.accent = "#6C5CE7"
		}
		appsBreakdown = append(appsBreakdown, web.PulseAppBreakdown{
			AppID:       appID,
			Name:        meta.name,
			AccentHex:   meta.accent,
			EventsCount: cnt,
			BytesUsed:   appBytesMap[appID],
			QuotaBytes:  a.cfg.PulseDefaultAppBytes(),
			Headline:    fmt.Sprintf("%d событий", cnt),
			Subline:     "Активность за " + period,
		})
	}
	sort.Slice(appsBreakdown, func(i, j int) bool {
		if appsBreakdown[i].EventsCount != appsBreakdown[j].EventsCount {
			return appsBreakdown[i].EventsCount > appsBreakdown[j].EventsCount
		}
		return appsBreakdown[i].AppID < appsBreakdown[j].AppID
	})

	quotas := []web.PulseQuota{
		{
			ScopeType: web.QuotaScopeUser,
			ScopeID:   userID,
			Label:     "Личная квота Pulse",
			UsedBytes: userUsed,
			MaxBytes:  a.cfg.PulseDefaultUserBytes(),
		},
	}

	return &web.PulseDashboard{
		Period:       period,
		ContextLabel: "Личный профиль",
		TotalEvents:  totalEvents,
		ActiveApps:   len(appCounts),
		SummaryMetrics: []web.PulseMetricCard{
			{Label: "Событий за период", Value: fmt.Sprintf("%d", totalEvents), Sublabel: period, AccentHex: "#6C5CE7"},
			{Label: "Активных приложений", Value: fmt.Sprintf("%d", len(appCounts)), Sublabel: "Экосистема Oxwald", AccentHex: "#00B894"},
		},
		DailySeries: dailySeries,
		Quotas:      quotas,
		Apps:        appsBreakdown,
	}, nil
}

// --- Helpers ---

func (a *webAdapter) loadWebUser(ctx context.Context, uid uuid.UUID) (*web.User, bool, error) {
	const q = `
SELECT u.id::text, u.username::text, u.display_name, u.email::text, u.avatar_url,
       u.is_owner, u.disabled_at, u.created_at, (t.enabled_at IS NOT NULL)
FROM users u
LEFT JOIN user_totp t ON t.user_id = u.id
WHERE u.id = $1`
	var (
		u          web.User
		disabledAt *time.Time
	)
	err := a.pool.QueryRow(ctx, q, uid).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.AvatarURL,
		&u.IsOwner, &disabledAt, &u.CreatedAt, &u.TOTPEnabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, web.ErrNotFound
		}
		return nil, false, err
	}
	return &u, disabledAt != nil, nil
}

func (a *webAdapter) issueWebSessionTokens(ctx context.Context, uid uuid.UUID, u web.User, deviceID *uuid.UUID, ip, userAgent string) (*web.TokenPair, error) {
	info, _ := a.oidcStore.GetUserClaimsInfo(ctx, uid)
	return a.issueWebSessionTokensWith(ctx, a.pool.Exec, uid, u, info, deviceID, ip, userAgent)
}

func (a *webAdapter) issueWebSessionTokensWith(
	ctx context.Context,
	exec func(context.Context, string, ...any) (pgconn.CommandTag, error),
	uid uuid.UUID, u web.User, info oidc.UserClaimsInfo, deviceID *uuid.UUID, ip, userAgent string,
) (*web.TokenPair, error) {
	refreshRaw, err := auth.RandomToken(32)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	sessionID := db.NewUUIDv7()
	var ipVal any
	if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
		ipVal = parsed.String()
	}

	scopes := []string{"openid", "profile", "email", "offline_access"}
	const insertSess = `
INSERT INTO sessions (
	id, user_id, device_id, app_id, refresh_token_hash, scopes,
	ip, user_agent, sliding_expires_at, created_at, last_refreshed_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`
	if _, err := exec(ctx, insertSess,
		sessionID, uid, deviceID, builtinPassAppID, auth.HashToken(refreshRaw), scopes,
		ipVal, userAgent, now.Add(a.cfg.SessionSlidingDuration()), now,
	); err != nil {
		return nil, err
	}

	devStr := ""
	if deviceID != nil {
		devStr = deviceID.String()
	}
	accessToken, err := a.jwtMgr.SignAccessToken(auth.Claims{
		Issuer:    a.cfg.IssuerURL,
		Subject:   uid.String(),
		Email:     u.Email,
		Name:      u.DisplayName,
		DeviceID:  devStr,
		SessionID: sessionID.String(),
		Audience:  builtinPassAppID,
		Azp:       builtinPassAppID,
		AppTier:   oidc.TierEcosystem,
		Fam:       info.FamilyID,
		FamilyID:  info.FamilyID,
		Teams:     info.Teams,
		Scope:     strings.Join(scopes, " "),
	})
	if err != nil {
		return nil, err
	}

	return &web.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshRaw,
		TokenType:    "Bearer",
		ExpiresIn:    int64(a.cfg.AccessTokenTTL().Seconds()),
		SessionID:    sessionID.String(),
		User:         u,
	}, nil
}

func (a *webAdapter) mapInvite(inv registration.Invite) web.Invite {
	gid := ""
	if inv.TargetGroupID != nil {
		gid = inv.TargetGroupID.String()
	}
	exp := inv.ExpiresAt
	return web.Invite{
		ID:              inv.ID.String(),
		Code:            inv.Code,
		Token:           inv.Token,
		ShareURL:        a.cfg.IssuerURL + "/register?invite=" + inv.Token,
		CreatedBy:       inv.CreatedBy.String(),
		TargetGroupType: inv.TargetGroupType,
		TargetGroupID:   gid,
		TargetRole:      inv.TargetRole,
		MaxUses:         inv.MaxUses,
		UsedCount:       inv.UsedCount,
		ExpiresAt:       &exp,
		RevokedAt:       inv.RevokedAt,
		CreatedAt:       inv.CreatedAt,
	}
}

func mapAppRecord(rec *apps.AppRecord) web.AppManifestRecord {
	tier := web.TierExternal
	if rec.Tier == idv1.AppTier_APP_TIER_ECOSYSTEM {
		tier = web.TierEcosystem
	}
	name := rec.AppID
	accent := ""
	var rawManifest json.RawMessage
	if rec.Manifest != nil {
		if rec.Manifest.GetName() != "" {
			name = rec.Manifest.GetName()
		}
		accent = rec.Manifest.GetAccentHex()
		if b, err := protojson.Marshal(rec.Manifest); err == nil {
			rawManifest = b
		}
	}
	return web.AppManifestRecord{
		AppID:         rec.AppID,
		Name:          name,
		Tier:          tier,
		AccentHex:     accent,
		RedirectURIs:  rec.RedirectURIs,
		AllowedScopes: rec.AllowedScopes,
		ManifestJSON:  rawManifest,
		CreatedAt:     rec.CreatedAt,
	}
}

func mapRegistrationError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, registration.ErrRegistrationClosed):
		return web.ErrRegistrationClosed
	case errors.Is(err, registration.ErrEmailTaken), errors.Is(err, registration.ErrUsernameTaken):
		return fmt.Errorf("%w: %v", web.ErrConflict, err)
	case errors.Is(err, registration.ErrInviteNotFound),
		errors.Is(err, registration.ErrInviteRevoked),
		errors.Is(err, registration.ErrInviteExpired),
		errors.Is(err, registration.ErrInviteExhausted):
		return fmt.Errorf("%w: %v", web.ErrInvalidInvite, err)
	case errors.Is(err, registration.ErrAccessRequestNotFound):
		return web.ErrNotFound
	case errors.Is(err, registration.ErrAccessRequestProcessed):
		return fmt.Errorf("%w: %v", web.ErrConflict, err)
	case errors.Is(err, registration.ErrInvalidInput),
		errors.Is(err, registration.ErrInvalidEmail),
		errors.Is(err, registration.ErrInvalidMode),
		errors.Is(err, registration.ErrModeNotApprovalQueue):
		return fmt.Errorf("%w: %v", web.ErrInvalidInput, err)
	default:
		return err
	}
}

func describeScopes(scopes []string) []web.ScopeInfo {
	out := make([]web.ScopeInfo, 0, len(scopes))
	for _, s := range scopes {
		title, desc := scopeMetadata(s)
		out = append(out, web.ScopeInfo{
			Name:        s,
			Title:       title,
			Description: desc,
		})
	}
	return out
}

func scopeMetadata(scope string) (string, string) {
	switch scope {
	case "openid":
		return "Идентификатор OxwaldPass", "Подтверждает вашу личность в приложении."
	case "profile":
		return "Профиль", "Имя пользователя, отображаемое имя и аватар."
	case "email":
		return "Электронная почта", "Доступ к вашему адресу электронной почты."
	case "offline_access":
		return "Долгоживущая сессия", "Позволяет обновлять доступ без повторного входа."
	case "pulse:write":
		return "Запись OxwaldPulse", "Отправка событий активности в OxwaldPulse."
	case "pulse:read":
		return "Чтение OxwaldPulse", "Просмотр статистики и метрик OxwaldPulse."
	case "vault:read", "vault:write":
		return "Зашифрованное хранилище Vault", "Синхронизация E2EE-данных приложения."
	case "devices:read", "devices:write":
		return "Устройства", "Просмотр и регистрация устройств аккаунта."
	case "groups:read", "groups:write":
		return "Семья и команды", "Доступ к данным вашей семьи и рабочих команд."
	case "notify:send":
		return "Уведомления", "Отправка уведомлений в экосистему Oxwald."
	case "actions:invoke":
		return "Кросс-приложенческие действия", "Выполнение автоматизаций и действий между приложениями."
	default:
		return scope, "Доступ к разрешению " + scope + "."
	}
}

func normalizeDeviceUserCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	if len(s) == 8 {
		return s[:4] + "-" + s[4:]
	}
	return strings.ToUpper(strings.TrimSpace(raw))
}
