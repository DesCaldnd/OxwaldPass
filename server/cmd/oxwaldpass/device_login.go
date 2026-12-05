package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	ibookDeviceClientID = "oxwald.ibook"
	devicePasskeyTTL    = 3 * time.Minute
)

var _ web.DeviceLoginBackend = (*webAdapter)(nil)

func (a *webAdapter) StartDevicePasskey(ctx context.Context, req web.DevicePasskeyStart, ip string) (*web.PasskeyCeremony, error) {
	native := a.devicePasskeyApp(req.ClientID)
	if native.passkeys == nil {
		return nil, web.ErrUnavailable
	}
	identifier := strings.TrimSpace(req.Identifier)
	if len(identifier) > 320 {
		return nil, web.ErrInvalidInput
	}
	tx, grantHash, grantExpiry, err := a.beginDeviceLogin(ctx, req.DeviceLoginGrant, ip)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	assertion, data, err := a.beginDevicePasskeyAssertion(ctx, tx, native, req.ClientID, identifier)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	data.Expires = now.Add(devicePasskeyTTL)
	if grantExpiry.Before(data.Expires) {
		data.Expires = grantExpiry
	}
	if !now.Before(data.Expires) {
		return nil, web.ErrDeviceCodeExpired
	}
	assertion.Response.Timeout = max(1, int(data.Expires.Sub(now).Milliseconds()))
	// This separate WebAuthn manager still has a non-opaque RP origin for the
	// library configuration. Record the native origin and require it explicitly.
	data.Origin = native.origin
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	sessionID, err := auth.RandomToken(24)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_passkey_ceremonies WHERE expires_at < clock_timestamp() - INTERVAL '15 minutes'`); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO device_passkey_ceremonies (device_code_hash, session_hash, session_data, identifier, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (device_code_hash) DO UPDATE
SET session_hash = EXCLUDED.session_hash, session_data = EXCLUDED.session_data,
    identifier = EXCLUDED.identifier, expires_at = EXCLUDED.expires_at`,
		grantHash, auth.HashToken(sessionID), encoded, identifier, data.Expires); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &web.PasskeyCeremony{SessionID: sessionID, PublicKey: assertion.Response}, nil
}

func (a *webAdapter) beginDevicePasskeyAssertion(ctx context.Context, tx pgx.Tx, native nativeDeviceApp, clientID, identifier string) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	verifyUser := webauthn.WithUserVerification(protocol.VerificationRequired)
	if identifier == "" {
		return native.passkeys.BeginDiscoverableLogin(verifyUser)
	}
	user, err := readDevicePasskeyUser(ctx, tx, nil, identifier)
	if err != nil && !errors.Is(err, web.ErrUnauthorized) {
		return nil, nil, err
	}
	if user != nil && len(user.Credentials) != 0 {
		assertion, data, err := native.passkeys.BeginLogin(user, verifyUser)
		if err != nil {
			return nil, nil, err
		}
		// Add decoys only to the client request. SessionData keeps the actual
		// owner and allowed credential IDs used by ValidateLogin.
		assertion.Response.AllowedCredentials = a.maskDevicePasskeyDescriptors(clientID, identifier, assertion.Response.AllowedCredentials)
		return assertion, data, nil
	}
	assertion, data, err := native.passkeys.BeginDiscoverableLogin(verifyUser)
	if err != nil {
		return nil, nil, err
	}
	data.UserID = a.devicePasskeyDecoy(clientID, identifier, -1, len(uuid.Nil))
	assertion.Response.AllowedCredentials = a.maskDevicePasskeyDescriptors(clientID, identifier, nil)
	return assertion, data, nil
}

func (a *webAdapter) maskDevicePasskeyDescriptors(clientID, identifier string, actual []protocol.CredentialDescriptor) []protocol.CredentialDescriptor {
	// Mix common opaque credential ID lengths without exposing authenticator metadata.
	lengths := [...]int{16, 20, 24, 32, 32, 48, 64, 64}
	masked := make([]protocol.CredentialDescriptor, len(lengths))
	var extra []protocol.CredentialDescriptor
	for _, credential := range actual {
		descriptor := protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: credential.CredentialID}
		index := -1
		for i, size := range lengths {
			if size == len(descriptor.CredentialID) && masked[i].CredentialID == nil {
				index = i
				break
			}
		}
		if index == -1 {
			extra = append(extra, descriptor)
		} else {
			masked[index] = descriptor
		}
	}
	for i, size := range lengths {
		if masked[i].CredentialID != nil {
			continue
		}
		if len(extra) > 0 {
			masked[i], extra = extra[0], extra[1:]
			continue
		}
		masked[i] = protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: a.devicePasskeyDecoy(clientID, identifier, i, size)}
	}
	masked = append(masked, extra...)
	slices.SortFunc(masked, func(a, b protocol.CredentialDescriptor) int { return bytes.Compare(a.CredentialID, b.CredentialID) })
	return masked
}

func (a *webAdapter) devicePasskeyDecoy(clientID, identifier string, slot, size int) []byte {
	mac := hmac.New(sha512.New, a.ibookPasskeyDecoyKey[:])
	_, _ = mac.Write([]byte(clientID + "/webauthn-decoy/" + strconv.Itoa(slot) + "/" + strings.ToLower(identifier)))
	return mac.Sum(nil)[:size]
}

func (a *webAdapter) FinishDevicePasskey(ctx context.Context, req web.DevicePasskeyFinish, ip string) error {
	native := a.devicePasskeyApp(req.ClientID)
	if native.passkeys == nil {
		return web.ErrUnavailable
	}
	if !deviceLoginToken(req.SessionID, 24) {
		return web.ErrDeviceCodeInvalid
	}
	tx, grantHash, _, err := a.beginDeviceLogin(ctx, req.DeviceLoginGrant, ip)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var encoded []byte
	var identifier string
	var expires time.Time
	err = tx.QueryRow(ctx, `
DELETE FROM device_passkey_ceremonies
WHERE device_code_hash = $1 AND session_hash = $2
RETURNING session_data, identifier, expires_at`, grantHash, auth.HashToken(req.SessionID)).Scan(&encoded, &identifier, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return web.ErrDeviceCodeInvalid
	}
	if err != nil {
		return err
	}
	if !time.Now().Before(expires) {
		return consumeFailedDevicePasskey(ctx, tx, web.ErrDeviceCodeExpired)
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(encoded, &data); err != nil {
		return err
	}
	if data.Origin != native.origin {
		return consumeFailedDevicePasskey(ctx, tx, web.ErrDeviceCodeInvalid)
	}
	userID, err := a.validateDevicePasskey(ctx, tx, native.passkeys, data, identifier, req.Credential)
	if errors.Is(err, web.ErrUnauthorized) {
		return consumeFailedDevicePasskey(ctx, tx, err)
	}
	if err != nil {
		return err
	}
	if !time.Now().Before(expires) {
		return web.ErrDeviceCodeExpired
	}
	return approveDeviceLogin(ctx, tx, grantHash, userID, expires)
}

func (a *webAdapter) validateDevicePasskey(ctx context.Context, tx pgx.Tx, passkeys *webauthn.WebAuthn, data webauthn.SessionData, identifier string, credential json.RawMessage) (uuid.UUID, error) {
	assertion, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil || assertion.Response.CollectedClientData.Origin != data.Origin || assertion.Response.CollectedClientData.CrossOrigin {
		return uuid.Nil, web.ErrUnauthorized
	}
	user, verified, err := a.validateDevicePasskeyAssertion(ctx, tx, passkeys, data, identifier, assertion)
	if err != nil {
		return uuid.Nil, err
	}
	if verified.Authenticator.CloneWarning {
		return uuid.Nil, web.ErrUnauthorized
	}
	if err := auth.NewPGWebAuthnStore(tx).UpdateCredentialSignCount(ctx, verified.ID, verified.Authenticator.SignCount, time.Now().UTC()); err != nil {
		if errors.Is(err, auth.ErrWebAuthnCredentialMissing) {
			return uuid.Nil, web.ErrUnauthorized
		}
		return uuid.Nil, err
	}
	return uuid.FromBytes(user.WebAuthnID())
}

func (a *webAdapter) validateDevicePasskeyAssertion(ctx context.Context, tx pgx.Tx, passkeys *webauthn.WebAuthn, data webauthn.SessionData, identifier string, assertion *protocol.ParsedCredentialAssertionData) (webauthn.User, *webauthn.Credential, error) {
	if len(data.UserID) != 0 {
		owner, err := uuid.FromBytes(data.UserID)
		if err != nil || owner == uuid.Nil || identifier == "" || len(data.AllowedCredentialIDs) == 0 {
			return nil, nil, web.ErrUnauthorized
		}
		user, err := readDevicePasskeyUser(ctx, tx, &owner, identifier)
		if err != nil {
			return nil, nil, err
		}
		verified, err := passkeys.ValidateLogin(user, data, assertion)
		if err != nil {
			return nil, nil, web.ErrUnauthorized
		}
		return user, verified, nil
	}
	// Only discoverable login (including a pre-upgrade in-flight ceremony) needs a handle.
	var storageErr error
	lookup := func(_ []byte, userHandle []byte) (webauthn.User, error) {
		id, err := uuid.FromBytes(userHandle)
		if err != nil {
			return nil, web.ErrUnauthorized
		}
		user, err := readDevicePasskeyUser(ctx, tx, &id, identifier)
		if err != nil && !errors.Is(err, web.ErrUnauthorized) {
			storageErr = err
		}
		return user, err
	}
	user, verified, err := passkeys.ValidatePasskeyLogin(lookup, data, assertion)
	if storageErr != nil {
		return nil, nil, storageErr
	}
	if err != nil {
		return nil, nil, web.ErrUnauthorized
	}
	return user, verified, nil
}

func readDevicePasskeyUser(ctx context.Context, tx pgx.Tx, owner *uuid.UUID, identifier string) (*auth.WebAuthnUser, error) {
	rows, err := tx.Query(ctx, `
SELECT id, username::text, display_name FROM users
WHERE disabled_at IS NULL AND ($1::uuid IS NULL OR id = $1)
  AND ($2::text = '' OR username = $2::text::citext OR email = $2::text::citext)
LIMIT 2 FOR SHARE`, owner, identifier)
	if err != nil {
		return nil, err
	}
	user, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (*auth.WebAuthnUser, error) {
		var user auth.WebAuthnUser
		err := row.Scan(&user.ID, &user.Username, &user.DisplayName)
		return &user, err
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) {
		return nil, web.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	user.Credentials, err = auth.NewPGWebAuthnStore(tx).ListCredentialsByUser(ctx, user.ID)
	return user, err
}

func consumeFailedDevicePasskey(ctx context.Context, tx pgx.Tx, failure error) error {
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return failure
}

func (a *webAdapter) ApproveDevicePassword(ctx context.Context, req web.DevicePasswordLogin, ip string) error {
	if len(strings.TrimSpace(req.Identifier)) > 320 {
		return web.ErrInvalidInput
	}
	tx, grantHash, expires, err := a.beginDeviceLogin(ctx, req.DeviceLoginGrant, ip)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	user, err := verifyWebCredentialsWith(ctx, tx, req.Identifier, req.Password, req.TOTPCode, true)
	if err != nil {
		return err
	}
	uid, err := uuid.Parse(user.ID)
	if err != nil {
		return err
	}
	return approveDeviceLogin(ctx, tx, grantHash, uid, expires)
}

func (a *webAdapter) beginDeviceLogin(ctx context.Context, grant web.DeviceLoginGrant, ip string) (pgx.Tx, string, time.Time, error) {
	_, configured := a.nativeDeviceApps[grant.ClientID]
	if (grant.ClientID != ibookDeviceClientID && !configured) || !deviceLoginToken(grant.DeviceCode, 32) {
		return nil, "", time.Time{}, web.ErrDeviceCodeInvalid
	}
	hash := auth.HashToken(grant.DeviceCode)
	if err := a.limitDeviceLogin(ctx, hash, ip); err != nil {
		return nil, "", time.Time{}, err
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	expires, err := lockNativeDeviceGrant(ctx, tx, hash, grant.ClientID)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, "", time.Time{}, err
	}
	return tx, hash, expires, nil
}

func lockNativeDeviceGrant(ctx context.Context, tx pgx.Tx, hash, clientID string) (time.Time, error) {
	var status, tier, secretHash string
	var scopes, allowed []string
	var expires time.Time
	err := tx.QueryRow(ctx, `
SELECT d.status, d.expires_at, d.scopes, a.tier, a.allowed_scopes, a.client_secret_hash
FROM device_codes d JOIN apps a ON a.app_id = d.app_id
WHERE d.device_code_hash = $1 AND d.app_id = $2
FOR UPDATE OF d FOR SHARE OF a`, hash, clientID).Scan(&status, &expires, &scopes, &tier, &allowed, &secretHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, web.ErrDeviceCodeInvalid
	}
	if err != nil {
		return time.Time{}, err
	}
	if status == oidc.DeviceStatusExpired || !time.Now().Before(expires) {
		return time.Time{}, web.ErrDeviceCodeExpired
	}
	if status != oidc.DeviceStatusPending || tier != oidc.TierEcosystem || secretHash != "" || (clientID == ibookDeviceClientID && len(scopes) != 3) {
		return time.Time{}, web.ErrDeviceCodeInvalid
	}
	for _, scope := range []string{"openid", "profile", "email"} {
		if !slices.Contains(scopes, scope) || (len(allowed) != 0 && !slices.Contains(allowed, scope)) {
			return time.Time{}, web.ErrDeviceCodeInvalid
		}
	}
	for _, scope := range scopes {
		if clientID != ibookDeviceClientID && !slices.Contains(allowed, scope) {
			return time.Time{}, web.ErrDeviceCodeInvalid
		}
	}
	return expires, nil
}

func approveDeviceLogin(ctx context.Context, tx pgx.Tx, grantHash string, userID uuid.UUID, expires time.Time) error {
	tag, err := tx.Exec(ctx, `
UPDATE device_codes
SET status = 'APPROVED', user_id = $2
WHERE device_code_hash = $1 AND status = 'PENDING' AND expires_at > clock_timestamp()
  AND $3::timestamptz > clock_timestamp()
  AND EXISTS (SELECT 1 FROM users WHERE id = $2 AND disabled_at IS NULL)`, grantHash, userID, expires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		if !time.Now().Before(expires) {
			return web.ErrDeviceCodeExpired
		}
		return web.ErrDeviceCodeInvalid
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_passkey_ceremonies WHERE device_code_hash = $1`, grantHash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func deviceLoginToken(value string, rawLength int) bool {
	encoding := base64.RawURLEncoding.Strict()
	if len(value) != encoding.EncodedLen(rawLength) {
		return false
	}
	decoded, err := encoding.DecodeString(value)
	return err == nil && len(decoded) == rawLength
}

func (a *webAdapter) limitDeviceLogin(ctx context.Context, grantHash, clientIP string) error {
	ip, err := netip.ParseAddr(clientIP)
	ipKey := "unknown"
	if err == nil {
		ipKey = ip.Unmap().WithZone("").String()
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM device_login_rate_limits WHERE expires_at < clock_timestamp() - INTERVAL '10 minutes'`); err != nil {
		return err
	}
	for _, bucket := range []struct {
		key   string
		limit int
	}{
		{ibookDeviceClientID, 300},
		{ibookDeviceClientID + "/ip/" + ipKey, 30},
		{ibookDeviceClientID + "/grant/" + grantHash, 10},
	} {
		tag, err := tx.Exec(ctx, `
INSERT INTO device_login_rate_limits (rate_key, attempts, expires_at)
VALUES ($1, 1, clock_timestamp() + INTERVAL '1 minute')
ON CONFLICT (rate_key) DO UPDATE
SET attempts = CASE WHEN device_login_rate_limits.expires_at <= clock_timestamp()
                    THEN 1 ELSE device_login_rate_limits.attempts + 1 END,
    expires_at = CASE WHEN device_login_rate_limits.expires_at <= clock_timestamp()
                      THEN EXCLUDED.expires_at ELSE device_login_rate_limits.expires_at END
WHERE device_login_rate_limits.expires_at <= clock_timestamp() OR device_login_rate_limits.attempts < $2`,
			bucket.key, bucket.limit)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return web.ErrDeviceLoginRateLimited
		}
	}
	return tx.Commit(ctx)
}
