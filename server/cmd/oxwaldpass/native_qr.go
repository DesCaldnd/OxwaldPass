package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type nativeQRRow struct {
	scanHash, verifierChallenge, name, status string
	match                                     int16
	choices                                   []int16
	userID, sessionID, deviceID               *uuid.UUID
	expires                                   time.Time
}

type nativeQRQuery func(context.Context, string, ...any) pgx.Row

func readNativeQR(ctx context.Context, query nativeQRQuery, id uuid.UUID, lock bool) (nativeQRRow, error) {
	const read = `
SELECT scan_token_hash, verifier_challenge, device_name, status, match_number,
       number_choices, approver_user_id, approver_session_id, approver_device_id, expires_at
FROM native_qr_logins WHERE id = $1`
	sql := read
	if lock {
		sql += " FOR UPDATE"
	}
	var row nativeQRRow
	err := query(ctx, sql, id).Scan(&row.scanHash, &row.verifierChallenge, &row.name, &row.status,
		&row.match, &row.choices, &row.userID, &row.sessionID, &row.deviceID, &row.expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nativeQRRow{}, web.ErrNotFound
	}
	return row, err
}

func (a *webAdapter) StartNativeQR(ctx context.Context, req web.NativeQRStart) (*web.NativeQRStarted, error) {
	name := strings.TrimSpace(req.DeviceName)
	if name == "" || len(name) > 100 || !auth.ValidNativeQRSecret(req.Challenge) {
		return nil, web.ErrInvalidInput
	}
	token, match, choices, err := auth.NativeQRMaterials()
	if err != nil {
		return nil, err
	}
	id := db.NewUUIDv7()
	expiry := time.Now().UTC().Add(auth.DefaultQRChallengeTTL)
	const insert = `
WITH expired AS (DELETE FROM native_qr_logins WHERE expires_at <= NOW())
INSERT INTO native_qr_logins (
    id, scan_token_hash, verifier_challenge, device_name, match_number, number_choices, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := a.pool.Exec(ctx, insert, id, auth.HashToken(token), req.Challenge, name, match, choices, expiry); err != nil {
		return nil, err
	}
	return &web.NativeQRStarted{ID: id.String(), ScanToken: token, ExpectedNumber: match, ExpiresAt: expiry}, nil
}

func (a *webAdapter) InspectNativeQR(ctx context.Context, req web.NativeQRScan) (*web.NativeQRDetails, error) {
	id, err := uuid.Parse(req.ID)
	if err != nil {
		return nil, web.ErrNotFound
	}
	row, err := readNativeQR(ctx, a.pool.QueryRow, id, false)
	if err != nil {
		return nil, err
	}
	if !auth.MatchesNativeQRScan(req.ScanToken, row.scanHash) ||
		row.status != "pending" || !time.Now().Before(row.expires) {
		return nil, web.ErrNotFound
	}
	return &web.NativeQRDetails{DeviceName: row.name, Choices: row.choices, ExpiresAt: row.expires}, nil
}

func (a *webAdapter) ApproveNativeQR(ctx context.Context, userID, sessionID string, req web.NativeQRApproval) (string, error) {
	id, err := uuid.Parse(req.ID)
	if err != nil {
		return "", web.ErrNotFound
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		return "", web.ErrUnauthorized
	}
	sid, err := uuid.Parse(sessionID)
	if err != nil {
		return "", web.ErrUnauthorized
	}
	did, err := uuid.Parse(req.DeviceID)
	if err != nil || len(req.Signature) != ed25519.SignatureSize {
		return "", web.ErrInvalidInput
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	row, err := readNativeQR(ctx, tx.QueryRow, id, true)
	if err != nil {
		return "", err
	}
	if !auth.MatchesNativeQRScan(req.ScanToken, row.scanHash) ||
		row.status != "pending" || !time.Now().Before(row.expires) {
		return "", web.ErrNotFound
	}
	key, err := nativeQRApproverKey(ctx, tx, uid, sid, did)
	if err != nil {
		return "", err
	}
	signed := auth.NativeQRSignatureMessage(id.String(), req.ScanToken, req.Number, req.Approve)
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signed, req.Signature) {
		return "", web.ErrForbidden
	}
	state := "denied"
	if req.Approve && req.Number == row.match {
		state = "approved"
	}
	const update = `
UPDATE native_qr_logins SET status = $2, approver_user_id = $3,
    approver_session_id = $4, approver_device_id = $5
WHERE id = $1`
	if _, err := tx.Exec(ctx, update, id, state, uid, sid, did); err != nil {
		return "", err
	}
	return state, tx.Commit(ctx)
}

func nativeQRApproverKey(ctx context.Context, tx pgx.Tx, userID, sessionID, deviceID uuid.UUID) (ed25519.PublicKey, error) {
	const query = `
SELECT d.ed25519_pub FROM devices d
JOIN sessions s ON s.user_id = d.user_id
JOIN users u ON u.id = d.user_id
WHERE d.id = $1 AND d.user_id = $2 AND d.revoked_at IS NULL
  AND s.id = $3 AND s.app_id = $4 AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
  AND u.disabled_at IS NULL
FOR SHARE OF d, s, u`
	var key []byte
	err := tx.QueryRow(ctx, query, deviceID, userID, sessionID, builtinPassAppID).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, web.ErrForbidden
	}
	return ed25519.PublicKey(key), err
}

func nativeQRVisibleState(row nativeQRRow, verifier string, now time.Time) (string, error) {
	if !auth.MatchesNativeQRVerifier(verifier, row.verifierChallenge) {
		return "", web.ErrNotFound
	}
	if !now.Before(row.expires) {
		return "expired", nil
	}
	return row.status, nil
}

func (a *webAdapter) PollNativeQR(ctx context.Context, req web.NativeQRPoll, ip, agent string) (*web.NativeQRStatus, error) {
	id, err := uuid.Parse(req.ID)
	if err != nil || !auth.ValidNativeQRSecret(req.Verifier) {
		return nil, web.ErrNotFound
	}
	row, err := readNativeQR(ctx, a.pool.QueryRow, id, false)
	if err != nil {
		return nil, err
	}
	state, err := nativeQRVisibleState(row, req.Verifier, time.Now())
	if err != nil {
		return nil, err
	}
	if state != "approved" {
		return &web.NativeQRStatus{State: state}, nil
	}
	if row.userID == nil || row.sessionID == nil || row.deviceID == nil {
		return nil, web.ErrNotFound
	}

	// Load profile information before acquiring a transaction connection.
	user, disabled, err := a.loadWebUser(ctx, *row.userID)
	if err != nil {
		return nil, err
	}
	if disabled {
		return nil, web.ErrForbidden
	}
	info, _ := a.oidcStore.GetUserClaimsInfo(ctx, *row.userID)
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	current, err := readNativeQR(ctx, tx.QueryRow, id, true)
	if err != nil {
		return nil, err
	}
	state, err = nativeQRVisibleState(current, req.Verifier, time.Now())
	if err != nil {
		return nil, err
	}
	if state != "approved" {
		return &web.NativeQRStatus{State: state}, nil
	}
	if _, err := nativeQRApproverKey(ctx, tx, *row.userID, *row.sessionID, *row.deviceID); err != nil {
		return nil, err
	}

	// Session creation and one-time consumption commit together. The approver's
	// device ID is never assigned to the newly signed-in device.
	tokens, err := a.issueWebSessionTokensWith(ctx, tx.Exec, *row.userID, *user, info, nil, ip, agent)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE native_qr_logins SET status = 'consumed' WHERE id = $1", id); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &web.NativeQRStatus{State: state, Tokens: tokens}, nil
}
