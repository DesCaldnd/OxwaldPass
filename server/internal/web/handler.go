package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

//go:embed templates/*.html templates/passkeys.js templates/native-qr.js
var templateFS embed.FS

const (
	sessionCookieName = "oxwald_access_token"
	maxJSONBodyBytes  = 1 << 20 // 1 MiB
)

// Handler serves the embedded OxwaldPass/OxwaldPulse Web UI and JSON REST API.
type Handler struct {
	deps      Dependencies
	templates map[string]*template.Template
	mux       *http.ServeMux
}

// NewHandler builds a Handler with all embedded templates parsed and routes registered.
func NewHandler(deps Dependencies) (*Handler, error) {
	if deps.Auth == nil {
		return nil, errors.New("web: Auth backend is required")
	}
	if deps.Admin == nil {
		return nil, errors.New("web: Admin backend is required")
	}
	if deps.Pulse == nil {
		return nil, errors.New("web: Pulse backend is required")
	}

	tmpls, err := parseTemplates()
	if err != nil {
		return nil, err
	}

	h := &Handler{
		deps:      deps,
		templates: tmpls,
		mux:       http.NewServeMux(),
	}
	h.RegisterRoutes(h.mux)
	return h, nil
}

// ServeHTTP dispatches incoming requests to the internal router.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

// RegisterRoutes attaches all Web UI, JSON API, and health routes to mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// Health endpoints
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)

	// Embedded Web UI pages
	mux.HandleFunc("GET /pass", h.handlePassHome)
	mux.HandleFunc("GET /pass/{$}", h.handlePassHome)
	mux.HandleFunc("GET /pass/login", h.handleLoginPage)
	mux.HandleFunc("POST /pass/login", h.handleLoginForm)
	mux.HandleFunc("GET /pass/register", h.handleRegisterPage)
	mux.HandleFunc("POST /pass/register", h.handleRegisterForm)
	mux.HandleFunc("GET /pass/consent", h.handleConsentPage)
	mux.HandleFunc("POST /pass/consent", h.handleConsentSubmit)
	mux.HandleFunc("GET /pass/device", h.handleDevicePage)
	mux.HandleFunc("GET /pass/device/passkey", h.handleDevicePasskeyPage)
	mux.HandleFunc("POST /pass/device", h.handleDeviceSubmit)
	mux.HandleFunc("GET /pass/admin", h.handleAdminPage)
	mux.HandleFunc("GET /pulse", h.handlePulsePage)

	// Public & Authenticated Auth JSON API
	mux.HandleFunc("POST /pass/api/v1/auth/login", h.handleAPILogin)
	mux.HandleFunc("POST /pass/api/v1/auth/register", h.handleAPIRegister)
	mux.HandleFunc("GET /pass/api/v1/auth/registration-mode", h.handleAPIRegistrationMode)
	mux.HandleFunc("PUT /pass/api/v1/auth/password", h.handleAPIChangePassword)
	mux.HandleFunc("PUT /pass/api/v1/profile/email", h.handleAPIChangeEmail)
	mux.HandleFunc("POST /pass/api/v1/auth/totp/setup", h.handleAPITOTPSetup)
	mux.HandleFunc("POST /pass/api/v1/auth/totp/verify", h.handleAPITOTPVerify)
	mux.HandleFunc("DELETE /pass/api/v1/auth/totp", h.handleAPITOTPDisable)
	h.registerNativeQR(mux)
	h.registerDeviceLogin(mux)
	h.registerNativeDeviceQR(mux)
	mux.HandleFunc("POST /pass/api/v1/auth/native-consent", h.handleNativeConsentBegin)
	mux.HandleFunc("POST /pass/api/v1/auth/native-consent/{id}", h.handleNativeConsentComplete)
	mux.HandleFunc("POST /pass/api/v1/auth/passkeys/login/start", h.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /pass/api/v1/auth/passkeys/login/finish", h.handlePasskeyLoginFinish)
	mux.HandleFunc("POST /pass/api/v1/auth/passkeys/register/start", h.handlePasskeyRegistrationBegin)
	mux.HandleFunc("POST /pass/api/v1/auth/passkeys/register/finish", h.handlePasskeyRegistrationFinish)
	mux.HandleFunc("GET /pass/api/v1/auth/passkeys", h.handlePasskeyList)
	mux.HandleFunc("DELETE /pass/api/v1/auth/passkeys/{id}", h.handlePasskeyRevoke)
	mux.HandleFunc("GET /.well-known/assetlinks.json", h.handleDigitalAssetLinks)
	mux.HandleFunc("GET /pass/security", h.handleSecurityPage)
	mux.HandleFunc("GET /pass/assets/passkeys.js", h.handlePasskeyScript)

	// Sessions JSON API
	mux.HandleFunc("GET /pass/api/v1/sessions", h.handleAPIListSessions)
	mux.HandleFunc("PUT /pass/api/v1/sessions/current/device", h.handleAPIBindSessionDevice)
	mux.HandleFunc("PUT /pass/api/v1/sessions/current/device/push", h.handleAPISetReleasePushToken)
	mux.HandleFunc("DELETE /pass/api/v1/sessions/{id}", h.handleAPIRevokeSession)
	mux.HandleFunc("POST /pass/api/v1/sessions/revoke-all", h.handleAPIRevokeAllSessions)
	if h.deps.VaultUsage != nil {
		mux.HandleFunc("GET /pass/api/v1/vault/usage", h.handleAPIVaultUsage)
	}

	// Owner-only Admin JSON API
	mux.HandleFunc("GET /pass/api/v1/admin/registration", h.handleAPIAdminGetRegistration)
	mux.HandleFunc("PUT /pass/api/v1/admin/registration", h.handleAPIAdminSetRegistration)
	mux.HandleFunc("GET /pass/api/v1/admin/invites", h.handleAPIAdminListInvites)
	mux.HandleFunc("POST /pass/api/v1/admin/invites", h.handleAPIAdminCreateInvite)
	mux.HandleFunc("DELETE /pass/api/v1/admin/invites/{id}", h.handleAPIAdminRevokeInvite)
	mux.HandleFunc("GET /pass/api/v1/admin/requests", h.handleAPIAdminListRequests)
	mux.HandleFunc("POST /pass/api/v1/admin/requests/{id}/approve", h.handleAPIAdminApproveRequest)
	mux.HandleFunc("POST /pass/api/v1/admin/requests/{id}/reject", h.handleAPIAdminRejectRequest)
	mux.HandleFunc("GET /pass/api/v1/admin/pulse-quotas", h.handleAPIAdminListPulseQuotas)
	mux.HandleFunc("PUT /pass/api/v1/admin/pulse-quotas", h.handleAPIAdminUpdatePulseQuota)
	mux.HandleFunc("GET /pass/api/v1/admin/apps", h.handleAPIAdminListApps)
	mux.HandleFunc("POST /pass/api/v1/admin/apps", h.handleAPIAdminUpsertApp)
	mux.HandleFunc("DELETE /pass/api/v1/admin/apps/{app_id}", h.handleAPIAdminDeleteApp)
}

func parseTemplates() (map[string]*template.Template, error) {
	funcMap := template.FuncMap{
		"initial":     firstRuneUpper,
		"formatBytes": formatBytes,
		"bytesToMB":   bytesToMB,
		"percent":     usagePercent,
		"join":        strings.Join,
	}
	pages := []string{
		"login.html",
		"device_passkey.html",
		"register.html",
		"consent.html",
		"device.html",
		"admin.html",
		"security.html",
		"pulse.html",
	}
	out := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		t, err := template.New("base.html").Funcs(funcMap).ParseFS(
			templateFS,
			"templates/base.html",
			"templates/"+page,
		)
		if err != nil {
			return nil, fmt.Errorf("web: parse template %s: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}

func (h *Handler) renderHTML(w http.ResponseWriter, status int, page string, data any) {
	tmpl, ok := h.templates[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "base.html", data); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if h.deps.Readiness != nil {
		if err := h.deps.Readiness.Ready(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status": "not_ready",
				"error":  err.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (h *Handler) extractAccessToken(r *http.Request) string {
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			return strings.TrimSpace(authz[7:])
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func (h *Handler) authenticate(r *http.Request) (*User, string, error) {
	token := h.extractAccessToken(r)
	if token == "" {
		return nil, "", ErrUnauthorized
	}
	return h.deps.Auth.AuthenticateToken(r.Context(), token)
}

func (h *Handler) requireAuthJSON(w http.ResponseWriter, r *http.Request) (*User, string, bool) {
	user, sessionID, err := h.authenticate(r)
	if err != nil || user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return nil, "", false
	}
	return user, sessionID, true
}

func (h *Handler) requireOwnerJSON(w http.ResponseWriter, r *http.Request) (*User, string, bool) {
	user, sessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return nil, "", false
	}
	if !user.IsOwner {
		writeError(w, http.StatusForbidden, "forbidden", "owner access required")
		return nil, "", false
	}
	return user, sessionID, true
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAgeSec int64) {
	if token == "" {
		return
	}
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(maxAgeSec),
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: code, Message: message})
}

func writeMappedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, ErrTOTPRequired):
		writeError(w, http.StatusUnauthorized, "totp_required", err.Error())
	case errors.Is(err, ErrInvalidTOTP):
		writeError(w, http.StatusUnauthorized, "invalid_totp", err.Error())
	case errors.Is(err, ErrInvalidPassword):
		writeError(w, http.StatusForbidden, "invalid_password", err.Error())
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
	case errors.Is(err, ErrRegistrationClosed):
		writeError(w, http.StatusForbidden, "registration_closed", err.Error())
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, ErrInvalidInvite):
		writeError(w, http.StatusBadRequest, "invalid_invite", err.Error())
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, ErrDeviceCodeInvalid), errors.Is(err, ErrDeviceCodeExpired):
		writeError(w, http.StatusBadRequest, "invalid_device_code", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: empty request body", ErrInvalidInput)
		}
		return fmt.Errorf("%w: invalid json: %v", ErrInvalidInput, err)
	}
	return nil
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if idx := strings.Index(xff, ","); idx != -1 {
			return strings.TrimSpace(xff[:idx])
		}
		return xff
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func safeNextURL(next, fallback string) string {
	next = strings.TrimSpace(next)
	parsed, err := url.ParseRequestURI(next)
	if err != nil || parsed.Host != "" || parsed.IsAbs() ||
		!strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "\\") {
		return fallback
	}
	return next
}

func firstRuneUpper(primary, fallback string) string {
	s := strings.TrimSpace(primary)
	if s == "" {
		s = strings.TrimSpace(fallback)
	}
	if s == "" {
		return "O"
	}
	r, _ := utf8.DecodeRuneInString(s)
	return strings.ToUpper(string(r))
}

func formatBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.1f ГБ", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.0f МБ", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.0f КБ", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d Б", b)
	}
}

func bytesToMB(b int64) int64 {
	if b <= 0 {
		return 0
	}
	return b / (1024 * 1024)
}

func usagePercent(used, max int64) int {
	if max <= 0 || used <= 0 {
		return 0
	}
	pct := int((used * 100) / max)
	if pct > 100 {
		return 100
	}
	return pct
}
