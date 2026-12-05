package web

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// RegistrationMode defines how new user registrations are handled.
type RegistrationMode string

const (
	ModeInviteOnly    RegistrationMode = "INVITE_ONLY"
	ModeApprovalQueue RegistrationMode = "APPROVAL_QUEUE"
	ModeClosed        RegistrationMode = "CLOSED"
)

// Valid reports whether m is a supported RegistrationMode.
func (m RegistrationMode) Valid() bool {
	switch m {
	case ModeInviteOnly, ModeApprovalQueue, ModeClosed:
		return true
	default:
		return false
	}
}

// AppTier distinguishes first-party ecosystem apps from external OIDC clients.
type AppTier string

const (
	TierEcosystem AppTier = "ECOSYSTEM"
	TierExternal  AppTier = "EXTERNAL"
)

// Valid reports whether t is a supported AppTier.
func (t AppTier) Valid() bool {
	return t == TierEcosystem || t == TierExternal
}

// QuotaScopeType identifies the level of a 3-tier OxwaldPulse quota.
type QuotaScopeType string

const (
	QuotaScopeGlobal QuotaScopeType = "GLOBAL"
	QuotaScopeApp    QuotaScopeType = "APP"
	QuotaScopeUser   QuotaScopeType = "USER"
)

// Valid reports whether q is a supported QuotaScopeType.
func (q QuotaScopeType) Valid() bool {
	switch q {
	case QuotaScopeGlobal, QuotaScopeApp, QuotaScopeUser:
		return true
	default:
		return false
	}
}

// Sentinel errors returned by backend implementations and mapped to HTTP status codes.
var (
	ErrUnauthorized       = errors.New("unauthorized")
	ErrForbidden          = errors.New("forbidden")
	ErrUnavailable        = errors.New("unavailable")
	ErrNotFound           = errors.New("not found")
	ErrConflict           = errors.New("conflict")
	ErrInvalidInput       = errors.New("invalid input")
	ErrRegistrationClosed = errors.New("registration closed")
	ErrTOTPRequired       = errors.New("totp required")
	ErrInvalidTOTP        = errors.New("invalid totp code")
	ErrInvalidPassword    = errors.New("incorrect current password")
	ErrInvalidInvite      = errors.New("invalid or expired invite")
	ErrDeviceCodeInvalid  = errors.New("invalid device code")
	ErrDeviceCodeExpired  = errors.New("device code expired")
)

// User represents an authenticated OxwaldPass account.
type User struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Email       string    `json:"email"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	IsOwner     bool      `json:"is_owner"`
	TOTPEnabled bool      `json:"totp_enabled"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

// SessionInfo describes an active user session.
type SessionInfo struct {
	ID               string    `json:"id"`
	UserID           string    `json:"user_id"`
	DeviceID         string    `json:"device_id,omitempty"`
	DeviceName       string    `json:"device_name,omitempty"`
	AppID            string    `json:"app_id,omitempty"`
	IP               string    `json:"ip,omitempty"`
	GeoCity          string    `json:"geo_city,omitempty"`
	UserAgent        string    `json:"user_agent,omitempty"`
	Current          bool      `json:"current"`
	SlidingExpiresAt time.Time `json:"sliding_expires_at"`
	CreatedAt        time.Time `json:"created_at"`
}

// TokenPair is returned after a successful login or immediate registration.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	SessionID    string `json:"session_id"`
	User         User   `json:"user"`
}

// LoginRequest carries credentials for password + optional TOTP authentication.
type LoginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	TOTPCode   string `json:"totp_code,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	IP         string `json:"-"`
	UserAgent  string `json:"-"`
}

// RegisterRequest carries input for invite-based registration or approval queue submission.
type RegisterRequest struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
	InviteCode  string `json:"invite_code,omitempty"`
	Note        string `json:"note,omitempty"`
}

// RegisterResult describes the outcome of a registration attempt.
type RegisterResult struct {
	Status    string     `json:"status"` // "REGISTERED" or "PENDING_APPROVAL"
	User      *User      `json:"user,omitempty"`
	Tokens    *TokenPair `json:"tokens,omitempty"`
	RequestID string     `json:"request_id,omitempty"`
	Message   string     `json:"message,omitempty"`
}

// TOTPSetupResult holds the provisioning secret, otpauth URI, and one-time backup codes.
type TOTPSetupResult struct {
	Secret      string   `json:"secret"`
	OTPAuthURL  string   `json:"otpauth_url"`
	BackupCodes []string `json:"backup_codes"`
}

// ScopeInfo describes a requested OAuth 2.1 scope for human-readable consent.
type ScopeInfo struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// ConsentChallenge represents a pending OAuth 2.1 authorization consent request.
type ConsentChallenge struct {
	ChallengeID     string      `json:"challenge_id"`
	ClientID        string      `json:"client_id"`
	AppName         string      `json:"app_name"`
	AppTier         AppTier     `json:"app_tier"`
	AccentHex       string      `json:"accent_hex,omitempty"`
	RedirectURI     string      `json:"redirect_uri"`
	RequestedScopes []ScopeInfo `json:"requested_scopes"`
	State           string      `json:"state,omitempty"`
}

// ConsentDecision records the user's approval or denial of a consent challenge.
type ConsentDecision struct {
	ChallengeID   string
	UserID        string
	Approved      bool
	GrantedScopes []string
}

// DeviceAuthInfo describes a pending RFC 8628 device authorization request.
type DeviceAuthInfo struct {
	UserCode  string      `json:"user_code"`
	ClientID  string      `json:"client_id"`
	AppName   string      `json:"app_name"`
	AppTier   AppTier     `json:"app_tier"`
	Scopes    []ScopeInfo `json:"scopes"`
	ExpiresAt time.Time   `json:"expires_at"`
}

// Invite represents a registration invite code/link.
type Invite struct {
	ID              string     `json:"id"`
	Code            string     `json:"code"`
	Token           string     `json:"token,omitempty"`
	ShareURL        string     `json:"share_url,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`
	TargetGroupType string     `json:"target_group_type"` // NONE, FAMILY, TEAM
	TargetGroupID   string     `json:"target_group_id,omitempty"`
	TargetRole      string     `json:"target_role,omitempty"`
	MaxUses         int        `json:"max_uses"`
	UsedCount       int        `json:"used_count"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// CreateInviteRequest specifies parameters for generating a new invite.
type CreateInviteRequest struct {
	TargetGroupType string `json:"target_group_type"`
	TargetGroupID   string `json:"target_group_id,omitempty"`
	TargetRole      string `json:"target_role,omitempty"`
	MaxUses         int    `json:"max_uses"`
	ExpiresInHours  int    `json:"expires_in_hours"`
}

// AccessRequest represents a user's pending/reviewed registration request.
type AccessRequest struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Note        string    `json:"note,omitempty"`
	Status      string    `json:"status"` // PENDING, APPROVED, REJECTED
	ReviewedBy  string    `json:"reviewed_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// AppManifestRecord represents a registered OAuth client / ecosystem app manifest.
type AppManifestRecord struct {
	AppID         string          `json:"app_id"`
	Name          string          `json:"name"`
	Tier          AppTier         `json:"tier"`
	AccentHex     string          `json:"accent_hex,omitempty"`
	RedirectURIs  []string        `json:"redirect_uris"`
	AllowedScopes []string        `json:"allowed_scopes"`
	ManifestJSON  json.RawMessage `json:"manifest_json,omitempty"`
	CreatedAt     time.Time       `json:"created_at,omitempty"`
}

// UpsertAppRequest creates or updates an AppManifest record.
type UpsertAppRequest struct {
	AppID         string          `json:"app_id"`
	Name          string          `json:"name"`
	Tier          AppTier         `json:"tier"`
	AccentHex     string          `json:"accent_hex,omitempty"`
	RedirectURIs  []string        `json:"redirect_uris"`
	AllowedScopes []string        `json:"allowed_scopes"`
	ManifestJSON  json.RawMessage `json:"manifest_json,omitempty"`
}

// PulseQuota represents a single 3-level OxwaldPulse storage quota.
type PulseQuota struct {
	ScopeType QuotaScopeType `json:"scope_type"`
	ScopeID   string         `json:"scope_id"`
	Label     string         `json:"label,omitempty"`
	UsedBytes int64          `json:"used_bytes"`
	MaxBytes  int64          `json:"max_bytes"`
	UpdatedAt time.Time      `json:"updated_at,omitempty"`
}

// UpdatePulseQuotaRequest updates a single OxwaldPulse quota limit.
type UpdatePulseQuotaRequest struct {
	ScopeType QuotaScopeType `json:"scope_type"`
	ScopeID   string         `json:"scope_id"`
	MaxBytes  int64          `json:"max_bytes"`
}

// PulseMetricCard represents a top-level KPI tile on the OxwaldPulse dashboard.
type PulseMetricCard struct {
	Label     string `json:"label"`
	Value     string `json:"value"`
	Sublabel  string `json:"sublabel,omitempty"`
	AccentHex string `json:"accent_hex,omitempty"`
}

// PulseDaySegment represents one app's share in a daily stacked bar.
type PulseDaySegment struct {
	AppID     string  `json:"app_id"`
	AppName   string  `json:"app_name"`
	AccentHex string  `json:"accent_hex"`
	Percent   float64 `json:"percent"` // 0..100 height percentage
}

// PulseDailyPoint represents one day's activity column.
type PulseDailyPoint struct {
	Day      string            `json:"day"`
	Label    string            `json:"label"`
	IsToday  bool              `json:"is_today,omitempty"`
	Segments []PulseDaySegment `json:"segments"`
}

// PulseAppBreakdown summarizes Pulse usage and activity for a single app.
type PulseAppBreakdown struct {
	AppID       string `json:"app_id"`
	Name        string `json:"name"`
	AccentHex   string `json:"accent_hex"`
	EventsCount int64  `json:"events_count"`
	BytesUsed   int64  `json:"bytes_used"`
	QuotaBytes  int64  `json:"quota_bytes"`
	Headline    string `json:"headline"`
	Subline     string `json:"subline,omitempty"`
}

// PulseDashboard contains the view model for the /pulse web dashboard.
type PulseDashboard struct {
	Period         string              `json:"period"`
	ContextLabel   string              `json:"context_label"`
	TotalEvents    int64               `json:"total_events"`
	ActiveApps     int                 `json:"active_apps"`
	SummaryMetrics []PulseMetricCard   `json:"summary_metrics"`
	DailySeries    []PulseDailyPoint   `json:"daily_series"`
	Quotas         []PulseQuota        `json:"quotas"`
	Apps           []PulseAppBreakdown `json:"apps"`
}

// AuthBackend defines authentication, registration, TOTP, session, OAuth consent,
// and RFC 8628 device flow operations required by internal/web.
type AuthBackend interface {
	AuthenticateToken(ctx context.Context, accessToken string) (*User, string, error)
	Login(ctx context.Context, req LoginRequest) (*TokenPair, error)
	Register(ctx context.Context, req RegisterRequest) (*RegisterResult, error)
	GetRegistrationMode(ctx context.Context) (RegistrationMode, error)
	ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error
	ChangeEmail(ctx context.Context, userID, currentPassword, email string) error

	SetupTOTP(ctx context.Context, userID string) (*TOTPSetupResult, error)
	VerifyTOTP(ctx context.Context, userID, code string) error
	DisableTOTP(ctx context.Context, userID, code string) error

	ListSessions(ctx context.Context, userID, currentSessionID string) ([]SessionInfo, error)
	BindSessionDevice(ctx context.Context, userID, sessionID, deviceID string) error
	SetSessionReleasePushEndpoint(ctx context.Context, userID, sessionID, endpoint, p256dh, auth string) error
	RevokeSession(ctx context.Context, userID, sessionID string) error
	RevokeAllSessions(ctx context.Context, userID, exceptSessionID string) error

	GetConsentChallenge(ctx context.Context, challengeID string) (*ConsentChallenge, error)
	SubmitConsent(ctx context.Context, decision ConsentDecision) (string, error)

	LookupDeviceCode(ctx context.Context, userCode string) (*DeviceAuthInfo, error)
	ApproveDeviceCode(ctx context.Context, userID, userCode string, approve bool) error
}

// AdminBackend defines owner-only administration operations.
type AdminBackend interface {
	GetRegistrationMode(ctx context.Context) (RegistrationMode, error)
	SetRegistrationMode(ctx context.Context, mode RegistrationMode) error

	ListInvites(ctx context.Context) ([]Invite, error)
	CreateInvite(ctx context.Context, actorUserID string, req CreateInviteRequest) (*Invite, error)
	RevokeInvite(ctx context.Context, inviteID string) error

	ListAccessRequests(ctx context.Context) ([]AccessRequest, error)
	ApproveAccessRequest(ctx context.Context, reviewerUserID, requestID string) error
	RejectAccessRequest(ctx context.Context, reviewerUserID, requestID string) error

	ListPulseQuotas(ctx context.Context) ([]PulseQuota, error)
	UpdatePulseQuota(ctx context.Context, req UpdatePulseQuotaRequest) (*PulseQuota, error)

	ListApps(ctx context.Context) ([]AppManifestRecord, error)
	UpsertApp(ctx context.Context, req UpsertAppRequest) (*AppManifestRecord, error)
	DeleteApp(ctx context.Context, appID string) error
}

// PulseBackend defines read operations for the /pulse web dashboard.
type PulseBackend interface {
	GetDashboard(ctx context.Context, userID, period string) (*PulseDashboard, error)
}

// ReadinessChecker is optionally wired to verify DB/storage health on /readyz.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
}

// Backend combines all three narrow interfaces for callers that expose a single facade.
type Backend interface {
	AuthBackend
	AdminBackend
	PulseBackend
}

// Dependencies configures a web Handler.
type Dependencies struct {
	Auth       AuthBackend
	Admin      AdminBackend
	Pulse      PulseBackend
	VaultUsage VaultUsageBackend
	Readiness  ReadinessChecker
	IssuerURL  string
	PulseURL   string
}
