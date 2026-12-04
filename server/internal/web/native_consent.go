package web

import (
	"context"
	"net/http"
	"strings"
)

type NativeConsentRequest struct {
	ClientID            string   `json:"client_id"`
	RedirectURI         string   `json:"redirect_uri"`
	CodeChallenge       string   `json:"code_challenge"`
	CodeChallengeMethod string   `json:"code_challenge_method"`
	Nonce               string   `json:"nonce,omitempty"`
	Scopes              []string `json:"scopes"`
}

type NativeConsentBackend interface {
	BeginNativeConsent(ctx context.Context, userID, sessionID string, req NativeConsentRequest) (*ConsentChallenge, error)
	CompleteNativeConsent(ctx context.Context, userID, sessionID, challengeID string, approved bool) (string, error)
}

func (h *Handler) nativeConsentAuth(w http.ResponseWriter, r *http.Request) (NativeConsentBackend, *User, string) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		writeMappedError(w, ErrUnauthorized)
		return nil, nil, ""
	}
	user, sessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return nil, nil, ""
	}
	backend, ok := h.deps.Auth.(NativeConsentBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "unsupported", "native SSO is unavailable")
		return nil, nil, ""
	}
	return backend, user, sessionID
}

func (h *Handler) handleNativeConsentBegin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	backend, user, sid := h.nativeConsentAuth(w, r)
	if backend == nil {
		return
	}
	var req NativeConsentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	challenge, err := backend.BeginNativeConsent(r.Context(), user.ID, sid, req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, challenge)
}

func (h *Handler) handleNativeConsentComplete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	backend, user, sid := h.nativeConsentAuth(w, r)
	if backend == nil {
		return
	}
	var req struct {
		Approved bool `json:"approved"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	code, err := backend.CompleteNativeConsent(r.Context(), user.ID, sid, r.PathValue("id"), req.Approved)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorization_code": code})
}
