package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeBackend struct {
	users          map[string]*User // token -> User
	sessionsByTok  map[string]string
	regMode        RegistrationMode
	invites        map[string]Invite
	requests       map[string]AccessRequest
	quotas         []PulseQuota
	apps           map[string]AppManifestRecord
	sessions       map[string][]SessionInfo
	challenges     map[string]ConsentChallenge
	deviceCodes    map[string]DeviceAuthInfo
	approvedDevice map[string]bool
	readyErr       error
	totpEnabled    map[string]bool
	nextID         int
}

func newFakeBackend() *fakeBackend {
	now := time.Now().UTC()
	owner := &User{
		ID:          "user-owner",
		Username:    "alexey",
		DisplayName: "Алексей",
		Email:       "alexey@oxwald.ru",
		IsOwner:     true,
		CreatedAt:   now,
	}
	member := &User{
		ID:          "user-member",
		Username:    "anya",
		DisplayName: "Аня",
		Email:       "anya@oxwald.ru",
		IsOwner:     false,
		CreatedAt:   now,
	}
	return &fakeBackend{
		users: map[string]*User{
			"owner-token":  owner,
			"member-token": member,
		},
		sessionsByTok: map[string]string{
			"owner-token":  "sess-owner-1",
			"member-token": "sess-member-1",
		},
		regMode: ModeInviteOnly,
		invites: map[string]Invite{
			"inv-1": {
				ID:              "inv-1",
				Code:            "OXW-74K9",
				Token:           "tok-74k9",
				ShareURL:        "https://oxwald.ru/pass/register?code=OXW-74K9",
				TargetGroupType: "FAMILY",
				MaxUses:         1,
				UsedCount:       0,
				CreatedAt:       now,
			},
		},
		requests: map[string]AccessRequest{
			"req-1": {
				ID:          "req-1",
				Username:    "maria",
				Email:       "maria@oxwald.ru",
				DisplayName: "Мария",
				Note:        "Хочу в общие списки Food",
				Status:      "PENDING",
				CreatedAt:   now,
			},
		},
		quotas: []PulseQuota{
			{ScopeType: QuotaScopeGlobal, ScopeID: "*", Label: "Сервер (Global)", UsedBytes: 1200 * 1024 * 1024, MaxBytes: 2048 * 1024 * 1024, UpdatedAt: now},
			{ScopeType: QuotaScopeApp, ScopeID: "oxwald.player", Label: "OxwaldPlayer", UsedBytes: 310 * 1024 * 1024, MaxBytes: 512 * 1024 * 1024, UpdatedAt: now},
			{ScopeType: QuotaScopeUser, ScopeID: "user-owner", Label: "Алексей", UsedBytes: 180 * 1024 * 1024, MaxBytes: 512 * 1024 * 1024, UpdatedAt: now},
		},
		apps: map[string]AppManifestRecord{
			"oxwald.food": {
				AppID:         "oxwald.food",
				Name:          "OxwaldFood",
				Tier:          TierEcosystem,
				AccentHex:     "#9F67FF",
				RedirectURIs:  []string{"oxwaldfood://callback"},
				AllowedScopes: []string{"openid", "profile", "email", "pulse:write"},
				CreatedAt:     now,
			},
			"home.assistant": {
				AppID:         "home.assistant",
				Name:          "Home Assistant",
				Tier:          TierExternal,
				RedirectURIs:  []string{"https://ha.local/auth/callback"},
				AllowedScopes: []string{"openid", "profile", "email"},
				CreatedAt:     now,
			},
		},
		sessions: map[string][]SessionInfo{
			"user-owner": {
				{ID: "sess-owner-1", UserID: "user-owner", DeviceName: "Pixel 8", IP: "95.31.1.2", GeoCity: "Москва", Current: true, SlidingExpiresAt: now.Add(24 * time.Hour), CreatedAt: now},
				{ID: "sess-owner-2", UserID: "user-owner", DeviceName: "Desktop-PC", IP: "95.31.1.3", GeoCity: "Москва", SlidingExpiresAt: now.Add(24 * time.Hour), CreatedAt: now},
			},
		},
		challenges: map[string]ConsentChallenge{
			"ch-ext": {
				ChallengeID: "ch-ext",
				ClientID:    "home.assistant",
				AppName:     "Home Assistant",
				AppTier:     TierExternal,
				RedirectURI: "https://ha.local/auth/callback",
				RequestedScopes: []ScopeInfo{
					{Name: "openid", Title: "OpenID", Description: "Базовый идентификатор"},
					{Name: "email", Title: "Электронная почта", Description: "Доступ к email"},
				},
			},
			"ch-eco": {
				ChallengeID: "ch-eco",
				ClientID:    "oxwald.food",
				AppName:     "OxwaldFood",
				AppTier:     TierEcosystem,
				AccentHex:   "#9F67FF",
				RedirectURI: "oxwaldfood://callback",
				RequestedScopes: []ScopeInfo{
					{Name: "openid", Title: "OpenID", Description: "Идентификатор"},
					{Name: "pulse:write", Title: "OxwaldPulse", Description: "Запись статистики"},
				},
			},
		},
		deviceCodes: map[string]DeviceAuthInfo{
			"WDJB-MJHT": {
				UserCode: "WDJB-MJHT",
				ClientID: "oxwald.cli",
				AppName:  "oxl CLI",
				AppTier:  TierEcosystem,
				Scopes:   []ScopeInfo{{Name: "openid"}, {Name: "devices:read"}},
			},
		},
		approvedDevice: map[string]bool{},
		totpEnabled:    map[string]bool{},
	}
}

// ReadinessChecker
func (f *fakeBackend) Ready(_ context.Context) error { return f.readyErr }

// AuthBackend
func (f *fakeBackend) AuthenticateToken(_ context.Context, accessToken string) (*User, string, error) {
	u, ok := f.users[accessToken]
	if !ok {
		return nil, "", ErrUnauthorized
	}
	return u, f.sessionsByTok[accessToken], nil
}

func (f *fakeBackend) Login(_ context.Context, req LoginRequest) (*TokenPair, error) {
	if req.Identifier == "alexey@oxwald.ru" && req.Password == "secret123" {
		if f.totpEnabled["user-owner"] {
			if req.TOTPCode == "" {
				return nil, ErrTOTPRequired
			}
			if req.TOTPCode != "123456" {
				return nil, ErrInvalidTOTP
			}
		}
		return &TokenPair{
			AccessToken:  "owner-token",
			RefreshToken: "owner-refresh",
			TokenType:    "Bearer",
			ExpiresIn:    900,
			SessionID:    "sess-owner-1",
			User:         *f.users["owner-token"],
		}, nil
	}
	return nil, ErrUnauthorized
}

func (f *fakeBackend) Register(_ context.Context, req RegisterRequest) (*RegisterResult, error) {
	switch f.regMode {
	case ModeClosed:
		return nil, ErrRegistrationClosed
	case ModeInviteOnly:
		found := false
		for _, inv := range f.invites {
			if inv.Code == req.InviteCode || inv.Token == req.InviteCode {
				found = true
				break
			}
		}
		if !found {
			return nil, ErrInvalidInvite
		}
		u := &User{ID: "user-new", Username: req.Username, DisplayName: req.DisplayName, Email: req.Email}
		return &RegisterResult{
			Status: "REGISTERED",
			User:   u,
			Tokens: &TokenPair{
				AccessToken:  "member-token",
				RefreshToken: "member-refresh",
				TokenType:    "Bearer",
				ExpiresIn:    900,
				SessionID:    "sess-new",
				User:         *u,
			},
		}, nil
	case ModeApprovalQueue:
		f.nextID++
		id := fmt.Sprintf("req-new-%d", f.nextID)
		f.requests[id] = AccessRequest{
			ID:          id,
			Username:    req.Username,
			Email:       req.Email,
			DisplayName: req.DisplayName,
			Note:        req.Note,
			Status:      "PENDING",
			CreatedAt:   time.Now().UTC(),
		}
		return &RegisterResult{
			Status:    "PENDING_APPROVAL",
			RequestID: id,
			Message:   "Заявка отправлена владельцу",
		}, nil
	default:
		return nil, ErrInvalidInput
	}
}

func (f *fakeBackend) GetRegistrationMode(_ context.Context) (RegistrationMode, error) {
	return f.regMode, nil
}

func (f *fakeBackend) ChangePassword(context.Context, string, string, string) error {
	return nil
}

func (f *fakeBackend) ChangeEmail(context.Context, string, string, string) error {
	return nil
}

func (f *fakeBackend) SetSessionReleasePushToken(context.Context, string, string, string) error {
	return nil
}

func (f *fakeBackend) BindSessionDevice(context.Context, string, string, string) error {
	return nil
}

func (f *fakeBackend) SetupTOTP(_ context.Context, userID string) (*TOTPSetupResult, error) {
	return &TOTPSetupResult{
		Secret:      "JBSWY3DPEHPK3PXP",
		OTPAuthURL:  "otpauth://totp/OxwaldPass:" + userID + "?secret=JBSWY3DPEHPK3PXP&issuer=OxwaldPass",
		BackupCodes: []string{"K9M2-P4X8", "Q7L1-V6N3"},
	}, nil
}

func (f *fakeBackend) VerifyTOTP(_ context.Context, userID, code string) error {
	if code != "123456" {
		return ErrInvalidTOTP
	}
	f.totpEnabled[userID] = true
	return nil
}

func (f *fakeBackend) DisableTOTP(_ context.Context, userID, code string) error {
	if code != "" && code != "123456" {
		return ErrInvalidTOTP
	}
	f.totpEnabled[userID] = false
	return nil
}

func (f *fakeBackend) ListSessions(_ context.Context, userID, currentSessionID string) ([]SessionInfo, error) {
	list := f.sessions[userID]
	out := make([]SessionInfo, len(list))
	for i, s := range list {
		s.Current = s.ID == currentSessionID
		out[i] = s
	}
	return out, nil
}

func (f *fakeBackend) RevokeSession(_ context.Context, userID, sessionID string) error {
	list := f.sessions[userID]
	for i, s := range list {
		if s.ID == sessionID {
			f.sessions[userID] = append(list[:i], list[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (f *fakeBackend) RevokeAllSessions(_ context.Context, userID, exceptSessionID string) error {
	if exceptSessionID == "" {
		f.sessions[userID] = nil
		return nil
	}
	var kept []SessionInfo
	for _, s := range f.sessions[userID] {
		if s.ID == exceptSessionID {
			kept = append(kept, s)
		}
	}
	f.sessions[userID] = kept
	return nil
}

func (f *fakeBackend) GetConsentChallenge(_ context.Context, challengeID string) (*ConsentChallenge, error) {
	ch, ok := f.challenges[challengeID]
	if !ok {
		return nil, ErrNotFound
	}
	return &ch, nil
}

func (f *fakeBackend) SubmitConsent(_ context.Context, decision ConsentDecision) (string, error) {
	ch, ok := f.challenges[decision.ChallengeID]
	if !ok {
		return "", ErrNotFound
	}
	if !decision.Approved {
		return ch.RedirectURI + "?error=access_denied", nil
	}
	return ch.RedirectURI + "?code=auth-code-123", nil
}

func (f *fakeBackend) LookupDeviceCode(_ context.Context, userCode string) (*DeviceAuthInfo, error) {
	dev, ok := f.deviceCodes[userCode]
	if !ok {
		return nil, ErrDeviceCodeInvalid
	}
	return &dev, nil
}

func (f *fakeBackend) ApproveDeviceCode(_ context.Context, _, userCode string, approve bool) error {
	if _, ok := f.deviceCodes[userCode]; !ok {
		return ErrDeviceCodeInvalid
	}
	f.approvedDevice[userCode] = approve
	return nil
}

// AdminBackend
func (f *fakeBackend) SetRegistrationMode(_ context.Context, mode RegistrationMode) error {
	f.regMode = mode
	return nil
}

func (f *fakeBackend) ListInvites(_ context.Context) ([]Invite, error) {
	out := make([]Invite, 0, len(f.invites))
	for _, v := range f.invites {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeBackend) CreateInvite(_ context.Context, actorUserID string, req CreateInviteRequest) (*Invite, error) {
	f.nextID++
	id := fmt.Sprintf("inv-%d", f.nextID+1)
	code := fmt.Sprintf("OXW-%04d", 1000+f.nextID)
	inv := Invite{
		ID:              id,
		Code:            code,
		Token:           "tok-" + id,
		ShareURL:        "https://oxwald.ru/pass/register?code=" + code,
		CreatedBy:       actorUserID,
		TargetGroupType: req.TargetGroupType,
		MaxUses:         req.MaxUses,
		CreatedAt:       time.Now().UTC(),
	}
	f.invites[id] = inv
	return &inv, nil
}

func (f *fakeBackend) RevokeInvite(_ context.Context, inviteID string) error {
	if _, ok := f.invites[inviteID]; !ok {
		return ErrNotFound
	}
	delete(f.invites, inviteID)
	return nil
}

func (f *fakeBackend) ListAccessRequests(_ context.Context) ([]AccessRequest, error) {
	out := make([]AccessRequest, 0, len(f.requests))
	for _, r := range f.requests {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeBackend) ApproveAccessRequest(_ context.Context, reviewerUserID, requestID string) error {
	req, ok := f.requests[requestID]
	if !ok {
		return ErrNotFound
	}
	req.Status = "APPROVED"
	req.ReviewedBy = reviewerUserID
	f.requests[requestID] = req
	return nil
}

func (f *fakeBackend) RejectAccessRequest(_ context.Context, reviewerUserID, requestID string) error {
	req, ok := f.requests[requestID]
	if !ok {
		return ErrNotFound
	}
	req.Status = "REJECTED"
	req.ReviewedBy = reviewerUserID
	f.requests[requestID] = req
	return nil
}

func (f *fakeBackend) ListPulseQuotas(_ context.Context) ([]PulseQuota, error) {
	out := make([]PulseQuota, len(f.quotas))
	copy(out, f.quotas)
	return out, nil
}

func (f *fakeBackend) UpdatePulseQuota(_ context.Context, req UpdatePulseQuotaRequest) (*PulseQuota, error) {
	for i, q := range f.quotas {
		if q.ScopeType == req.ScopeType && q.ScopeID == req.ScopeID {
			f.quotas[i].MaxBytes = req.MaxBytes
			f.quotas[i].UpdatedAt = time.Now().UTC()
			res := f.quotas[i]
			return &res, nil
		}
	}
	q := PulseQuota{
		ScopeType: req.ScopeType,
		ScopeID:   req.ScopeID,
		MaxBytes:  req.MaxBytes,
		UpdatedAt: time.Now().UTC(),
	}
	f.quotas = append(f.quotas, q)
	return &q, nil
}

func (f *fakeBackend) ListApps(_ context.Context) ([]AppManifestRecord, error) {
	out := make([]AppManifestRecord, 0, len(f.apps))
	for _, a := range f.apps {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeBackend) UpsertApp(_ context.Context, req UpsertAppRequest) (*AppManifestRecord, error) {
	rec := AppManifestRecord{
		AppID:         req.AppID,
		Name:          req.Name,
		Tier:          req.Tier,
		AccentHex:     req.AccentHex,
		RedirectURIs:  req.RedirectURIs,
		AllowedScopes: req.AllowedScopes,
		ManifestJSON:  req.ManifestJSON,
		CreatedAt:     time.Now().UTC(),
	}
	f.apps[req.AppID] = rec
	return &rec, nil
}

func (f *fakeBackend) DeleteApp(_ context.Context, appID string) error {
	if _, ok := f.apps[appID]; !ok {
		return ErrNotFound
	}
	delete(f.apps, appID)
	return nil
}

// PulseBackend
func (f *fakeBackend) GetDashboard(_ context.Context, _ string, period string) (*PulseDashboard, error) {
	return &PulseDashboard{
		Period:       period,
		ContextLabel: "Личное",
		TotalEvents:  420,
		ActiveApps:   3,
		SummaryMetrics: []PulseMetricCard{
			{Label: "В приложениях", Value: "23 ч", Sublabel: "за период", AccentHex: "#5EEAD4"},
			{Label: "Спасено еды", Value: "27", Sublabel: "OxwaldFood", AccentHex: "#9F67FF"},
			{Label: "Скачано", Value: "128 ГБ", Sublabel: "OxwaldTorrent", AccentHex: "#5B8CFF"},
		},
		DailySeries: []PulseDailyPoint{
			{Day: "2026-12-01", Label: "пн", Segments: []PulseDaySegment{{AppID: "oxwald.player", AppName: "Player", AccentHex: "#A79BFF", Percent: 45}}},
			{Day: "2026-12-02", Label: "вт", IsToday: true, Segments: []PulseDaySegment{{AppID: "oxwald.food", AppName: "Food", AccentHex: "#9F67FF", Percent: 60}}},
		},
		Quotas: f.quotas,
		Apps: []PulseAppBreakdown{
			{AppID: "oxwald.player", Name: "OxwaldPlayer", AccentHex: "#A79BFF", EventsCount: 210, BytesUsed: 310 * 1024 * 1024, QuotaBytes: 512 * 1024 * 1024, Headline: "14 ч 20 мин музыки и книг"},
			{AppID: "oxwald.food", Name: "OxwaldFood", AccentHex: "#9F67FF", EventsCount: 110, BytesUsed: 42 * 1024 * 1024, QuotaBytes: 256 * 1024 * 1024, Headline: "Спасено 27 · списано 2"},
		},
	}, nil
}

func newTestHandler(t *testing.T) (*Handler, *fakeBackend) {
	t.Helper()
	fb := newFakeBackend()
	h, err := NewHandler(Dependencies{
		Auth:      fb,
		Admin:     fb,
		Pulse:     fb,
		Readiness: fb,
		IssuerURL: "https://oxwald.ru/pass",
		PulseURL:  "https://oxwald.ru/pulse",
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
	return h, fb
}

func doJSON(h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNewHandlerValidation(t *testing.T) {
	fb := newFakeBackend()
	if _, err := NewHandler(Dependencies{Admin: fb, Pulse: fb}); err == nil {
		t.Fatal("expected error when Auth is nil")
	}
	if _, err := NewHandler(Dependencies{Auth: fb, Pulse: fb}); err == nil {
		t.Fatal("expected error when Admin is nil")
	}
	if _, err := NewHandler(Dependencies{Auth: fb, Admin: fb}); err == nil {
		t.Fatal("expected error when Pulse is nil")
	}
}

func TestHealthAndReadyEndpoints(t *testing.T) {
	h, fb := newTestHandler(t)

	rec := doJSON(h, http.MethodGet, "/healthz", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("/healthz unexpected: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(h, http.MethodGet, "/readyz", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ready"`) {
		t.Fatalf("/readyz unexpected: %d %s", rec.Code, rec.Body.String())
	}

	fb.readyErr = errors.New("postgres unreachable")
	rec = doJSON(h, http.MethodGet, "/readyz", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when not ready, got %d", rec.Code)
	}
}

func TestHTMLPagesRenderWithOxwaldDesign(t *testing.T) {
	h, fb := newTestHandler(t)

	t.Run("login page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/pass/login", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{"#0F0C1D", "#1C1640", "#5EEAD4", "Onest", "JetBrains Mono", "Passkey", "totp_code", "Вход по QR", "/pass/register"} {
			if !strings.Contains(body, want) {
				t.Errorf("login page missing %q", want)
			}
		}
	})

	t.Run("register page INVITE_ONLY, APPROVAL_QUEUE, CLOSED", func(t *testing.T) {
		// INVITE_ONLY
		fb.regMode = ModeInviteOnly
		req := httptest.NewRequest(http.MethodGet, "/pass/register?code=OXW-74K9", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `value="OXW-74K9"`) || !strings.Contains(rec.Body.String(), "INVITE_ONLY") {
			t.Fatalf("expected invite_code prefilled in INVITE_ONLY mode")
		}

		// APPROVAL_QUEUE
		fb.regMode = ModeApprovalQueue
		req = httptest.NewRequest(http.MethodGet, "/pass/register", nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "APPROVAL_QUEUE") || !strings.Contains(rec.Body.String(), `name="note"`) {
			t.Fatalf("expected approval queue form in APPROVAL_QUEUE mode")
		}

		// CLOSED
		fb.regMode = ModeClosed
		req = httptest.NewRequest(http.MethodGet, "/pass/register", nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CLOSED") || strings.Contains(rec.Body.String(), `id="register-form"`) {
			t.Fatalf("expected closed notice without form in CLOSED mode")
		}
		fb.regMode = ModeInviteOnly
	})

	t.Run("consent page EXTERNAL vs ECOSYSTEM", func(t *testing.T) {
		// Unauthenticated redirects to login
		req := httptest.NewRequest(http.MethodGet, "/pass/consent?challenge=ch-ext", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 for unauthenticated consent, got %d", rec.Code)
		}

		// EXTERNAL
		req = httptest.NewRequest(http.MethodGet, "/pass/consent?challenge=ch-ext", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for external consent, got %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "EXTERNAL") || !strings.Contains(body, "Home Assistant") || !strings.Contains(body, "Изоляция тира") {
			t.Fatalf("external consent missing tier isolation details")
		}

		// ECOSYSTEM
		req = httptest.NewRequest(http.MethodGet, "/pass/consent?challenge=ch-eco", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for ecosystem consent, got %d", rec.Code)
		}
		body = rec.Body.String()
		if !strings.Contains(body, "ECOSYSTEM") || !strings.Contains(body, "OxwaldFood") || !strings.Contains(body, "pulse:write") {
			t.Fatalf("ecosystem consent missing expected details")
		}

		// Submit approval
		form := url.Values{"challenge": {"ch-eco"}, "decision": {"approve"}, "scopes": {"openid", "pulse:write"}}
		req = httptest.NewRequest(http.MethodPost, "/pass/consent", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "code=auth-code-123") {
			t.Fatalf("expected redirect with auth code, got %d %s", rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("device flow page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/pass/device?user_code=WDJB-MJHT", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "WDJB-MJHT") || !strings.Contains(body, "oxl CLI") {
			t.Fatalf("device page missing looked up device info")
		}

		// Approve device
		form := url.Values{"user_code": {"WDJB-MJHT"}, "decision": {"approve"}}
		req = httptest.NewRequest(http.MethodPost, "/pass/device", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !fb.approvedDevice["WDJB-MJHT"] {
			t.Fatalf("expected device approval to succeed, got %d", rec.Code)
		}
	})

	t.Run("admin page owner check and rendering", func(t *testing.T) {
		// Unauthenticated -> 302
		req := httptest.NewRequest(http.MethodGet, "/pass/admin", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 for unauthenticated admin, got %d", rec.Code)
		}

		// Non-owner -> 403
		req = httptest.NewRequest(http.MethodGet, "/pass/admin", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "member-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-owner admin, got %d", rec.Code)
		}

		// Owner -> 200
		req = httptest.NewRequest(http.MethodGet, "/pass/admin", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "owner-token"})
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for owner admin, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{"OXW-74K9", "maria@oxwald.ru", "oxwald.food", "home.assistant", "GLOBAL", "APP", "USER"} {
			if !strings.Contains(body, want) {
				t.Errorf("admin page missing %q", want)
			}
		}
	})

	t.Run("pulse dashboard page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/pulse?period=month", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "member-token"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for pulse page, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{"OxwaldPulse", "23 ч", "OxwaldPlayer", "OxwaldFood", "GLOBAL", "420"} {
			if !strings.Contains(body, want) {
				t.Errorf("pulse page missing %q", want)
			}
		}
	})
}

func TestReleasePushRequiresAuthAndExplicitToken(t *testing.T) {
	h, _ := newTestHandler(t)
	const path = "/pass/api/v1/sessions/current/device/push"
	if rec := doJSON(h, http.MethodPut, path, "", map[string]string{"token": ""}); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous update returned %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodPut, path, "owner-token", map[string]string{}); rec.Code != http.StatusBadRequest {
		t.Errorf("missing token returned %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodPut, path, "owner-token", map[string]string{"endpoint": ""}); rec.Code != http.StatusBadRequest {
		t.Errorf("old push protocol returned %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodPut, path, "owner-token", map[string]string{"token": ""}); rec.Code != http.StatusNoContent {
		t.Errorf("explicit removal returned %d", rec.Code)
	}
}

func TestAuthAndSessionsJSONAPI(t *testing.T) {
	h, fb := newTestHandler(t)

	// Public registration mode
	rec := doJSON(h, http.MethodGet, "/pass/api/v1/auth/registration-mode", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"INVITE_ONLY"`) {
		t.Fatalf("unexpected registration-mode response: %d %s", rec.Code, rec.Body.String())
	}

	// Login success
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/login", "", map[string]string{
		"identifier": "alexey@oxwald.ru",
		"password":   "secret123",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", rec.Code, rec.Body.String())
	}
	var pair TokenPair
	if err := json.Unmarshal(rec.Body.Bytes(), &pair); err != nil || pair.AccessToken != "owner-token" {
		t.Fatalf("unexpected token pair: %v %+v", err, pair)
	}
	if len(rec.Result().Cookies()) == 0 {
		t.Fatalf("expected session cookie to be set on login")
	}

	// Login invalid password -> 401
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/login", "", map[string]string{
		"identifier": "alexey@oxwald.ru",
		"password":   "wrong",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad password, got %d", rec.Code)
	}

	// TOTP setup + verify + login requiring TOTP + disable
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/totp/setup", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth totp setup, got %d", rec.Code)
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/totp/setup", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "JBSWY3DPEHPK3PXP") {
		t.Fatalf("unexpected totp setup: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/totp/verify", "owner-token", map[string]string{"code": "123456"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 totp verify, got %d", rec.Code)
	}
	// Now login without TOTP fails with totp_required
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/login", "", map[string]string{
		"identifier": "alexey@oxwald.ru",
		"password":   "secret123",
	})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "totp_required") {
		t.Fatalf("expected totp_required 401, got %d %s", rec.Code, rec.Body.String())
	}
	// Login with TOTP succeeds
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/login", "", map[string]string{
		"identifier": "alexey@oxwald.ru",
		"password":   "secret123",
		"totp_code":  "123456",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login with TOTP, got %d", rec.Code)
	}
	// Disable TOTP
	rec = doJSON(h, http.MethodDelete, "/pass/api/v1/auth/totp", "owner-token", map[string]string{"code": "123456"})
	if rec.Code != http.StatusOK || fb.totpEnabled["user-owner"] {
		t.Fatalf("expected TOTP disabled, got %d", rec.Code)
	}

	// Register flows: INVITE_ONLY, APPROVAL_QUEUE, CLOSED
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/register", "", map[string]string{
		"username": "ivan", "email": "ivan@oxwald.ru", "password": "password123", "invite_code": "BAD",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid invite, got %d", rec.Code)
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/register", "", map[string]string{
		"username": "ivan", "email": "ivan@oxwald.ru", "display_name": "Иван", "password": "password123", "invite_code": "OXW-74K9",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid invite register, got %d %s", rec.Code, rec.Body.String())
	}

	fb.regMode = ModeApprovalQueue
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/register", "", map[string]string{
		"username": "oleg", "email": "oleg@oxwald.ru", "password": "password123", "note": "Привет",
	})
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "PENDING_APPROVAL") {
		t.Fatalf("expected 202 for approval queue, got %d %s", rec.Code, rec.Body.String())
	}

	fb.regMode = ModeClosed
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/auth/register", "", map[string]string{
		"username": "oleg", "email": "oleg@oxwald.ru", "password": "password123",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for closed registration, got %d", rec.Code)
	}
	fb.regMode = ModeInviteOnly

	// Sessions list, revoke one, revoke all
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/sessions", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sess-owner-2") {
		t.Fatalf("expected sessions list, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodDelete, "/pass/api/v1/sessions/sess-owner-2", "owner-token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking session, got %d", rec.Code)
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/sessions/revoke-all", "owner-token", map[string]bool{"keep_current": false})
	if rec.Code != http.StatusOK || len(fb.sessions["user-owner"]) != 0 {
		t.Fatalf("expected all sessions revoked, got %d len=%d", rec.Code, len(fb.sessions["user-owner"]))
	}
}

func TestAdminJSONAPIAuthorizationAndEndpoints(t *testing.T) {
	h, fb := newTestHandler(t)

	// Every admin endpoint must return 401 for unauth and 403 for non-owner
	adminChecks := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/pass/api/v1/admin/registration", nil},
		{http.MethodPut, "/pass/api/v1/admin/registration", map[string]string{"mode": "CLOSED"}},
		{http.MethodGet, "/pass/api/v1/admin/invites", nil},
		{http.MethodPost, "/pass/api/v1/admin/invites", map[string]any{"target_group_type": "NONE"}},
		{http.MethodDelete, "/pass/api/v1/admin/invites/inv-1", nil},
		{http.MethodGet, "/pass/api/v1/admin/requests", nil},
		{http.MethodPost, "/pass/api/v1/admin/requests/req-1/approve", nil},
		{http.MethodPost, "/pass/api/v1/admin/requests/req-1/reject", nil},
		{http.MethodGet, "/pass/api/v1/admin/pulse-quotas", nil},
		{http.MethodPut, "/pass/api/v1/admin/pulse-quotas", map[string]any{"scope_type": "GLOBAL", "scope_id": "*", "max_bytes": 1024}},
		{http.MethodGet, "/pass/api/v1/admin/apps", nil},
		{http.MethodPost, "/pass/api/v1/admin/apps", map[string]any{"app_id": "x.y", "name": "XY", "tier": "EXTERNAL"}},
		{http.MethodDelete, "/pass/api/v1/admin/apps/oxwald.food", nil},
	}

	for _, tc := range adminChecks {
		rec := doJSON(h, tc.method, tc.path, "", tc.body)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without token: expected 401, got %d", tc.method, tc.path, rec.Code)
		}
		rec = doJSON(h, tc.method, tc.path, "member-token", tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as non-owner: expected 403, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Owner operations succeed
	// 1. Registration mode
	rec := doJSON(h, http.MethodPut, "/pass/api/v1/admin/registration", "owner-token", map[string]string{"mode": "APPROVAL_QUEUE"})
	if rec.Code != http.StatusOK || fb.regMode != ModeApprovalQueue {
		t.Fatalf("failed updating registration mode: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPut, "/pass/api/v1/admin/registration", "owner-token", map[string]string{"mode": "INVALID"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rec.Code)
	}
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/admin/registration", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "APPROVAL_QUEUE") {
		t.Fatalf("unexpected get registration mode: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Invites CRUD
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/admin/invites", "owner-token", map[string]any{
		"target_group_type": "TEAM", "max_uses": 5, "expires_in_hours": 48,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create invite, got %d %s", rec.Code, rec.Body.String())
	}
	var createdInv Invite
	_ = json.Unmarshal(rec.Body.Bytes(), &createdInv)
	if !strings.HasPrefix(createdInv.Code, "OXW-") {
		t.Fatalf("expected OXW- invite code, got %q", createdInv.Code)
	}
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/admin/invites", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), createdInv.Code) {
		t.Fatalf("expected created invite in list: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodDelete, "/pass/api/v1/admin/invites/"+createdInv.ID, "owner-token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoke invite, got %d", rec.Code)
	}

	// 3. Access Requests Approve / Reject
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/admin/requests", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "maria@oxwald.ru") {
		t.Fatalf("expected requests list, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/admin/requests/req-1/approve", "owner-token", nil)
	if rec.Code != http.StatusOK || fb.requests["req-1"].Status != "APPROVED" {
		t.Fatalf("expected req-1 approved, got %d", rec.Code)
	}
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/admin/requests/req-1/reject", "owner-token", nil)
	if rec.Code != http.StatusOK || fb.requests["req-1"].Status != "REJECTED" {
		t.Fatalf("expected req-1 rejected, got %d", rec.Code)
	}

	// 4. 3-level Pulse Quotas
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/admin/pulse-quotas", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GLOBAL") {
		t.Fatalf("expected pulse quotas list, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPut, "/pass/api/v1/admin/pulse-quotas", "owner-token", map[string]any{
		"scope_type": "APP", "scope_id": "oxwald.buffer", "max_bytes": 256 * 1024 * 1024,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oxwald.buffer") {
		t.Fatalf("expected quota update 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Apps CRUD
	rec = doJSON(h, http.MethodPost, "/pass/api/v1/admin/apps", "owner-token", map[string]any{
		"app_id":         "oxwald.torrent",
		"name":           "OxwaldTorrent",
		"tier":           "ECOSYSTEM",
		"redirect_uris":  []string{"oxwaldtorrent://cb"},
		"allowed_scopes": []string{"openid", "profile", "pulse:write"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 upsert app, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodGet, "/pass/api/v1/admin/apps", "owner-token", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oxwald.torrent") {
		t.Fatalf("expected apps list to include oxwald.torrent, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodDelete, "/pass/api/v1/admin/apps/oxwald.torrent", "owner-token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 delete app, got %d", rec.Code)
	}
}
