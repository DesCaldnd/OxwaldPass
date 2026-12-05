package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type PasskeyCeremony struct {
	SessionID string `json:"session_id"`
	PublicKey any    `json:"publicKey"`
}

type PasskeySummary struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type PasskeyBackend interface {
	AndroidPasskeyFingerprint() string
	BeginPasskeyLogin(ctx context.Context, identifier string) (*PasskeyCeremony, error)
	FinishPasskeyLogin(ctx context.Context, identifier, session, ip, userAgent string, credential json.RawMessage) (*TokenPair, error)
	BeginPasskeyRegistration(ctx context.Context, actor User, password, totp string) (*PasskeyCeremony, error)
	FinishPasskeyRegistration(ctx context.Context, actor User, session, name string, credential json.RawMessage) error
	ListPasskeys(ctx context.Context, actor User) ([]PasskeySummary, error)
	RevokePasskey(ctx context.Context, actor User, id, password, totp string) error
}

func (h *Handler) passkeyBackend(w http.ResponseWriter) PasskeyBackend {
	w.Header().Set("Cache-Control", "no-store")
	backend, ok := h.deps.Auth.(PasskeyBackend)
	if !ok {
		writeMappedError(w, ErrUnavailable)
		return nil
	}
	return backend
}

func (h *Handler) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	options, err := backend.BeginPasskeyLogin(r.Context(), req.Identifier)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (h *Handler) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	var req struct {
		Identifier string          `json:"identifier"`
		Session    string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	tokens, err := backend.FinishPasskeyLogin(r.Context(), req.Identifier, req.Session, clientIP(r), r.UserAgent(), req.Credential)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	setSessionCookie(w, r, tokens.AccessToken, tokens.ExpiresIn)
	writeJSON(w, http.StatusOK, tokens)
}

func (h *Handler) handlePasskeyRegistrationBegin(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		TOTP     string `json:"totp_code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	options, err := backend.BeginPasskeyRegistration(r.Context(), *user, req.Password, req.TOTP)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (h *Handler) handlePasskeyRegistrationFinish(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		Session    string          `json:"session_id"`
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	if err := backend.FinishPasskeyRegistration(r.Context(), *user, req.Session, req.Name, req.Credential); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"registered": true})
}

func (h *Handler) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	keys, err := backend.ListPasskeys(r.Context(), *user)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string][]PasskeySummary{"passkeys": keys})
}

func (h *Handler) handlePasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	backend := h.passkeyBackend(w)
	if backend == nil {
		return
	}
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		TOTP     string `json:"totp_code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	if err := backend.RevokePasskey(r.Context(), *user, r.PathValue("id"), req.Password, req.TOTP); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type AndroidCredentialLink struct {
	PackageName string
	Fingerprint string
}

func (h *Handler) handleDigitalAssetLinks(w http.ResponseWriter, r *http.Request) {
	const (
		shareCredentials = "delegate_permission/common.get_login_creds"
		handleURLs       = "delegate_permission/common.handle_all_urls"
	)
	links := make([]map[string]any, 0, 3)
	if backend, ok := h.deps.Auth.(PasskeyBackend); ok && backend.AndroidPasskeyFingerprint() != "" {
		links = append(links, androidAssetLink("ru.oxwald.pass", backend.AndroidPasskeyFingerprint(),
			shareCredentials, handleURLs))
	}
	if backend, ok := h.deps.Auth.(interface{ IBookPasskeyFingerprint() string }); ok && backend.IBookPasskeyFingerprint() != "" {
		links = append(links, androidAssetLink("ru.oxwald.oxwaldibook", backend.IBookPasskeyFingerprint(),
			shareCredentials, handleURLs))
	}
	if backend, ok := h.deps.Auth.(interface {
		NativeAndroidCredentialLinks() []AndroidCredentialLink
	}); ok {
		for _, app := range backend.NativeAndroidCredentialLinks() {
			links = append(links, androidAssetLink(app.PackageName, app.Fingerprint, shareCredentials))
		}
	}
	if len(links) == 0 {
		http.NotFound(w, r)
		return
	}
	// An Android app including this statement list also needs the HTTPS site
	// itself in the credential-sharing group. Never derive it from request headers.
	issuer, err := url.Parse(h.deps.IssuerURL)
	if err == nil && issuer.Scheme == "https" && issuer.Hostname() != "" && issuer.User == nil {
		origin := url.URL{Scheme: issuer.Scheme, Host: strings.TrimSuffix(strings.ToLower(issuer.Host), ":443")}
		links = append(links, map[string]any{
			"relation": []string{shareCredentials},
			"target":   map[string]string{"namespace": "web", "site": origin.String()},
		})
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, links)
}

func androidAssetLink(packageName, fingerprint string, relations ...string) map[string]any {
	return map[string]any{
		"relation": relations,
		"target": map[string]any{
			"namespace":                "android_app",
			"package_name":             packageName,
			"sha256_cert_fingerprints": []string{fingerprint},
		},
	}
}

func (h *Handler) handleSecurityPage(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil {
		http.Redirect(w, r, "/pass/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	h.renderHTML(w, http.StatusOK, "security.html", map[string]any{
		"Title": "Безопасность", "Layout": "auth", "ActiveNav": "security", "User": user,
	})
}

func (h *Handler) handlePasskeyScript(w http.ResponseWriter, r *http.Request) {
	script, err := templateFS.ReadFile("templates/passkeys.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(script)
}
