package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

var ErrDeviceLoginRateLimited = errors.New("device login rate limited")

type DeviceLoginGrant struct {
	ClientID   string `json:"client_id"`
	DeviceCode string `json:"device_code"`
}

type DevicePasskeyStart struct {
	DeviceLoginGrant
	Identifier string `json:"identifier"`
}

type DevicePasskeyFinish struct {
	DeviceLoginGrant
	SessionID  string          `json:"session_id"`
	Credential json.RawMessage `json:"credential"`
}

type DevicePasswordLogin struct {
	DeviceLoginGrant
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	TOTPCode   string `json:"totp_code"`
}

type DeviceLoginBackend interface {
	StartDevicePasskey(context.Context, DevicePasskeyStart, string) (*PasskeyCeremony, error)
	FinishDevicePasskey(context.Context, DevicePasskeyFinish, string) error
	ApproveDevicePassword(context.Context, DevicePasswordLogin, string) error
}

func (h *Handler) registerDeviceLogin(mux *http.ServeMux) {
	backend, ok := h.deps.Auth.(DeviceLoginBackend)
	if !ok {
		return
	}
	const prefix = "POST /pass/api/v1/auth/device/"
	approved := struct {
		Approved bool `json:"approved"`
	}{Approved: true}
	mux.HandleFunc(prefix+"passkey/start", deviceLoginHandler(func(ctx context.Context, req DevicePasskeyStart, ip string) (any, error) {
		return backend.StartDevicePasskey(ctx, req, ip)
	}))
	mux.HandleFunc(prefix+"passkey/finish", deviceLoginHandler(func(ctx context.Context, req DevicePasskeyFinish, ip string) (any, error) {
		return approved, backend.FinishDevicePasskey(ctx, req, ip)
	}))
	mux.HandleFunc(prefix+"password", deviceLoginHandler(func(ctx context.Context, req DevicePasswordLogin, ip string) (any, error) {
		return approved, backend.ApproveDevicePassword(ctx, req, ip)
	}))
}

func deviceLoginHandler[T any](login func(context.Context, T, string) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			writeDeviceLoginError(w, ErrInvalidInput)
			return
		}
		var req T
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
		if decoder.Decode(&req) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			writeDeviceLoginError(w, ErrInvalidInput)
			return
		}
		result, err := login(r.Context(), req, clientIP(r))
		if err != nil {
			writeDeviceLoginError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func writeDeviceLoginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid device login request")
	case errors.Is(err, ErrDeviceCodeExpired):
		writeError(w, http.StatusBadRequest, "expired_token", "Device grant or passkey challenge expired")
	case errors.Is(err, ErrDeviceCodeInvalid):
		writeError(w, http.StatusBadRequest, "invalid_grant", "Invalid device grant or passkey challenge")
	case errors.Is(err, ErrTOTPRequired):
		writeError(w, http.StatusUnauthorized, "totp_required", "TOTP code required")
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrForbidden), errors.Is(err, ErrInvalidTOTP):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid credentials")
	case errors.Is(err, ErrDeviceLoginRateLimited):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many device login attempts")
	default:
		writeMappedError(w, err)
	}
}
