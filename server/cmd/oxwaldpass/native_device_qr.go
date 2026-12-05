package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (a *webAdapter) InspectNativeDeviceQR(ctx context.Context, code, proof string) (*web.NativeDeviceQRInfo, error) {
	if len(proof) != sha256.Size*2 {
		return nil, web.ErrDeviceCodeInvalid
	}
	var hash, client string
	err := a.pool.QueryRow(ctx, `
SELECT d.device_code_hash, d.app_id FROM device_codes AS d
JOIN apps AS a ON a.app_id = d.app_id
WHERE d.user_code = $1 AND d.status = 'PENDING' AND d.expires_at > clock_timestamp()
  AND a.tier = 'ECOSYSTEM' AND a.client_secret_hash = ''
  AND d.scopes <@ a.allowed_scopes`, normalizeDeviceUserCode(code)).Scan(&hash, &client)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, web.ErrDeviceCodeInvalid
	}
	if err != nil {
		return nil, err
	}
	if _, ok := a.nativeDeviceApps[client]; !ok || !matchesDeviceQRProof(proof, hash) {
		return nil, web.ErrDeviceCodeInvalid
	}
	info, err := a.LookupDeviceCode(ctx, code)
	if err != nil {
		return nil, err
	}
	return &web.NativeDeviceQRInfo{DeviceAuthInfo: *info, ProofChallenge: proof}, nil
}

func (a *webAdapter) DecideNativeDeviceQR(ctx context.Context, userID, sessionID string, req web.NativeDeviceQRDecision) (string, error) {
	if _, ok := a.nativeDeviceApps[req.ClientID]; !ok || len(req.Signature) != ed25519.SignatureSize {
		return "", web.ErrForbidden
	}
	user, userErr := uuid.Parse(userID)
	session, sessionErr := uuid.Parse(sessionID)
	device, deviceErr := uuid.Parse(req.DeviceID)
	if userErr != nil || sessionErr != nil || deviceErr != nil || device == uuid.Nil {
		return "", web.ErrForbidden
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var hash string
	var expires time.Time
	err = tx.QueryRow(ctx, `
SELECT d.device_code_hash, d.expires_at FROM device_codes AS d
JOIN apps AS a ON a.app_id = d.app_id
WHERE d.user_code = $1 AND d.app_id = $2 AND d.status = 'PENDING' AND d.expires_at > clock_timestamp()
  AND a.tier = 'ECOSYSTEM' AND a.client_secret_hash = ''
  AND d.scopes <@ a.allowed_scopes
FOR UPDATE OF d FOR SHARE OF a`, req.UserCode, req.ClientID).Scan(&hash, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", web.ErrDeviceCodeInvalid
	}
	if err != nil {
		return "", err
	}
	if !matchesDeviceQRProof(req.ProofChallenge, hash) {
		return "", web.ErrForbidden
	}
	key, err := nativeQRApproverKey(ctx, tx, user, session, device)
	if err != nil {
		return "", err
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, nativeDeviceQRMessage(session, req), req.Signature) {
		return "", web.ErrForbidden
	}
	if req.Approve {
		if err := approveDeviceLogin(ctx, tx, hash, user, expires); err != nil {
			return "", err
		}
		return "approved", nil
	}

	tag, err := tx.Exec(ctx, `
UPDATE device_codes SET status = 'DENIED'
WHERE device_code_hash = $1 AND status = 'PENDING' AND expires_at > clock_timestamp()`, hash)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", web.ErrDeviceCodeExpired
	}
	return "denied", tx.Commit(ctx)
}

func matchesDeviceQRProof(proof, hash string) bool {
	return subtle.ConstantTimeCompare([]byte(proof), []byte(nativeDeviceQRChallenge(hash))) == 1
}

func nativeDeviceQRChallenge(hash string) string {
	challenge := sha256.Sum256([]byte("oxwald-native-device-qr-proof-v1\x00" + hash))
	return hex.EncodeToString(challenge[:])
}

func nativeDeviceQRMessage(session uuid.UUID, req web.NativeDeviceQRDecision) []byte {
	return []byte("oxwald-native-device-qr-v1\n" + session.String() + "\n" + req.ClientID +
		"\n" + req.UserCode + "\n" + req.ProofChallenge + "\n" + strconv.FormatBool(req.Approve))
}
