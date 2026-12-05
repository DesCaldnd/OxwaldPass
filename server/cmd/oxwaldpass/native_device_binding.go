package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const nativeDeviceBindPath = "/pass/api/v1/auth/device/bind"

func (a *webAdapter) serveNativeDeviceBinding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || len(headers[0]) > 16<<10 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	scheme, token, ok := strings.Cut(headers[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	claims, err := a.jwtMgr.VerifyAccessToken(r.Context(), token)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, configured := a.nativeDeviceApps[claims.Audience]
	if !configured || claims.Azp != claims.Audience || claims.AppTier != oidc.TierEcosystem ||
		!slices.Contains(strings.Fields(claims.Scope), "devices:write") {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	var request struct {
		DeviceID  string `json:"device_id"`
		Signature string `json:"signature"`
	}
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	body.DisallowUnknownFields()
	if !decodeReleaseRequest(body, &request) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	device, err := uuid.Parse(request.DeviceID)
	if err != nil || device == uuid.Nil || device.String() != request.DeviceID ||
		!deviceLoginToken(request.Signature, ed25519.SignatureSize) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	signature, _ := base64.RawURLEncoding.Strict().DecodeString(request.Signature)
	err = a.bindNativeSessionDevice(r.Context(), claims, device, signature)
	switch {
	case errors.Is(err, web.ErrForbidden):
		w.WriteHeader(http.StatusForbidden)
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *webAdapter) bindNativeSessionDevice(ctx context.Context, claims *auth.Claims, device uuid.UUID, signature []byte) error {
	user, userErr := uuid.Parse(claims.Subject)
	session, sessionErr := uuid.Parse(claims.SessionID)
	if userErr != nil || sessionErr != nil || user == uuid.Nil || session == uuid.Nil ||
		(claims.DeviceID != "" && claims.DeviceID != device.String()) {
		return web.ErrForbidden
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Share-lock the directory identity before updating the session, matching
	// device revocation's device-then-session lock ordering.
	var key []byte
	err = tx.QueryRow(ctx, `
SELECT ed25519_pub FROM devices
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
  AND octet_length(ed25519_pub) = 32 AND octet_length(x25519_pub) = 32
FOR SHARE`, device, user).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return web.ErrForbidden
	}
	if err != nil {
		return err
	}
	message := nativeDeviceBindingMessage(session, claims.Audience, device)
	if !ed25519.Verify(ed25519.PublicKey(key), message, signature) {
		return web.ErrForbidden
	}
	tag, err := tx.Exec(ctx, `
UPDATE sessions AS s SET device_id = $3
WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $4
  AND s.revoked_at IS NULL AND s.sliding_expires_at > clock_timestamp()
  AND (s.device_id IS NULL OR s.device_id = $3)
  AND 'devices:write' = ANY(s.scopes)
  AND EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.disabled_at IS NULL)
  AND EXISTS (SELECT 1 FROM apps AS a WHERE a.app_id = $4 AND a.tier = 'ECOSYSTEM'
              AND a.client_secret_hash = '' AND 'devices:write' = ANY(a.allowed_scopes))`,
		session, user, device, claims.Audience)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return web.ErrForbidden
	}
	return tx.Commit(ctx)
}

func nativeDeviceBindingMessage(session uuid.UUID, appID string, device uuid.UUID) []byte {
	return []byte("oxwald-device-binding-v1\n" + session.String() + "\n" + appID + "\n" + device.String())
}
