package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var _ web.PasskeyBackend = (*webAdapter)(nil)

func (a *webAdapter) configurePasskeys() error {
	issuer, err := url.Parse(a.cfg.IssuerURL)
	if err != nil {
		return err
	}
	origins := []string{issuer.Scheme + "://" + issuer.Host}
	if configured := a.cfg.WebAuthnAndroidSHA256; configured != "" {
		fingerprint, origin, err := androidPasskeyTrust(configured)
		if err != nil {
			return err
		}
		origins = append(origins, origin)
		a.androidFingerprint = fingerprint
	}
	a.passkeys, err = auth.NewWebAuthnManager(issuer.Hostname(), "OxwaldPass", origins, auth.NewPGWebAuthnStore(a.pool))
	if err != nil {
		return err
	}
	if err := a.configureIBookPasskeys(issuer, origins[0]); err != nil {
		return err
	}
	return a.configureNativeDeviceApps(issuer, origins[0])
}

func (a *webAdapter) configureIBookPasskeys(issuer *url.URL, webOrigin string) error {
	if a.cfg.WebAuthnIBookSHA256 == "" {
		return nil
	}
	fingerprint, origin, err := androidPasskeyTrust(a.cfg.WebAuthnIBookSHA256)
	if err != nil {
		return err
	}
	if fingerprint == a.androidFingerprint {
		return errors.New("OxwaldIBook and OxwaldPass must have different Android signing certificates")
	}
	a.ibookPasskeys, err = webauthn.New(&webauthn.Config{
		RPID:            issuer.Hostname(),
		RPDisplayName:   "OxwaldPass",
		RPOrigins:       []string{webOrigin},
		RPOpaqueOrigins: []string{origin},
	})
	if err != nil {
		return err
	}

	a.ibookFingerprint, a.ibookPasskeyOrigin = fingerprint, origin
	return nil
}

func (a *webAdapter) AndroidPasskeyFingerprint() string { return a.androidFingerprint }

func (a *webAdapter) IBookPasskeyFingerprint() string { return a.ibookFingerprint }

func androidPasskeyTrust(configured string) (fingerprint, origin string, err error) {
	digest, err := hex.DecodeString(strings.ReplaceAll(configured, ":", ""))
	if err != nil || len(digest) != 32 {
		return "", "", errors.New("invalid Android signing certificate fingerprint")
	}
	octets := make([]string, 0, len(digest))
	for _, octet := range digest {
		octets = append(octets, strings.ToUpper(hex.EncodeToString([]byte{octet})))
	}
	return strings.Join(octets, ":"), "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(digest), nil
}

func (a *webAdapter) findPasskeyUser(ctx context.Context, identifier string) (*web.User, uuid.UUID, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || len(identifier) > 320 {
		return nil, uuid.Nil, web.ErrInvalidInput
	}
	var uid uuid.UUID
	err := a.pool.QueryRow(ctx, `SELECT id FROM users WHERE (username = $1 OR email = $1) AND disabled_at IS NULL`, identifier).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, uuid.Nil, web.ErrUnauthorized
	}
	if err != nil {
		return nil, uuid.Nil, err
	}
	user, disabled, err := a.loadWebUser(ctx, uid)
	if err != nil || disabled {
		return nil, uuid.Nil, web.ErrUnauthorized
	}
	return user, uid, nil
}

func (a *webAdapter) BeginPasskeyLogin(ctx context.Context, identifier string) (*web.PasskeyCeremony, error) {
	if a.passkeys == nil {
		return nil, web.ErrUnavailable
	}
	user, uid, err := a.findPasskeyUser(ctx, identifier)
	if err != nil {
		return nil, err
	}
	session, assertion, err := a.passkeys.BeginLogin(ctx, &auth.WebAuthnUser{
		ID: uid, Username: user.Username, DisplayName: user.DisplayName,
	})
	if errors.Is(err, auth.ErrWebAuthnCredentialMissing) {
		return nil, web.ErrUnauthorized
	}
	if errors.Is(err, auth.ErrWebAuthnSessionsBusy) {
		return nil, web.ErrUnavailable
	}
	if err != nil {
		return nil, err
	}
	return &web.PasskeyCeremony{SessionID: session, PublicKey: assertion.Response}, nil
}

func (a *webAdapter) FinishPasskeyLogin(ctx context.Context, identifier, session, ip, userAgent string, credential json.RawMessage) (*web.TokenPair, error) {
	if a.passkeys == nil {
		return nil, web.ErrUnavailable
	}
	user, uid, err := a.findPasskeyUser(ctx, identifier)
	if err != nil {
		return nil, err
	}
	request, err := passkeyCredentialRequest(ctx, credential)
	if err != nil {
		return nil, err
	}
	_, err = a.passkeys.FinishLogin(ctx, &auth.WebAuthnUser{
		ID: uid, Username: user.Username, DisplayName: user.DisplayName,
	}, session, request)
	if err != nil {
		return nil, web.ErrUnauthorized
	}
	return a.issueWebSessionTokens(ctx, uid, *user, nil, ip, userAgent)
}

func (a *webAdapter) BeginPasskeyRegistration(ctx context.Context, actor web.User, password, totp string) (*web.PasskeyCeremony, error) {
	if a.passkeys == nil {
		return nil, web.ErrUnavailable
	}
	uid, err := a.reauthenticatePasskeyOwner(ctx, actor, password, totp)
	if err != nil {
		return nil, err
	}
	session, creation, err := a.passkeys.BeginRegistration(ctx, &auth.WebAuthnUser{
		ID: uid, Username: actor.Username, DisplayName: actor.DisplayName,
	})
	if errors.Is(err, auth.ErrWebAuthnSessionsBusy) {
		return nil, web.ErrUnavailable
	}
	if err != nil {
		return nil, err
	}
	return &web.PasskeyCeremony{SessionID: session, PublicKey: creation.Response}, nil
}

func (a *webAdapter) FinishPasskeyRegistration(ctx context.Context, actor web.User, session, name string, credential json.RawMessage) error {
	if a.passkeys == nil {
		return web.ErrUnavailable
	}
	uid, err := uuid.Parse(actor.ID)
	if err != nil {
		return web.ErrUnauthorized
	}
	name = strings.TrimSpace(name)
	if len(name) > 120 {
		return web.ErrInvalidInput
	}
	request, err := passkeyCredentialRequest(ctx, credential)
	if err != nil {
		return err
	}
	_, err = a.passkeys.FinishRegistration(ctx, &auth.WebAuthnUser{
		ID: uid, Username: actor.Username, DisplayName: actor.DisplayName,
	}, session, name, request)
	if err != nil {
		return web.ErrInvalidInput
	}
	return nil
}

func (a *webAdapter) ListPasskeys(ctx context.Context, actor web.User) ([]web.PasskeySummary, error) {
	if a.passkeys == nil {
		return nil, web.ErrUnavailable
	}
	uid, err := uuid.Parse(actor.ID)
	if err != nil {
		return nil, web.ErrUnauthorized
	}
	records, err := a.passkeys.ListCredentials(ctx, uid)
	if err != nil {
		return nil, err
	}
	keys := make([]web.PasskeySummary, 0, len(records))
	for _, record := range records {
		keys = append(keys, web.PasskeySummary{
			ID: record.ID.String(), Name: record.Name, CreatedAt: record.CreatedAt, LastUsedAt: record.LastUsedAt,
		})
	}
	return keys, nil
}

func (a *webAdapter) RevokePasskey(ctx context.Context, actor web.User, id, password, totp string) error {
	if a.passkeys == nil {
		return web.ErrUnavailable
	}
	keyID, err := uuid.Parse(id)
	if err != nil {
		return web.ErrInvalidInput
	}
	uid, err := a.reauthenticatePasskeyOwner(ctx, actor, password, totp)
	if errors.Is(err, web.ErrUnauthorized) {
		return web.ErrInvalidPassword
	}
	if err != nil {
		return err
	}
	err = a.passkeys.DeleteCredential(ctx, uid, keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return web.ErrNotFound
	}
	return err
}

func (a *webAdapter) reauthenticatePasskeyOwner(ctx context.Context, actor web.User, password, totp string) (uuid.UUID, error) {
	uid, err := uuid.Parse(actor.ID)
	if err != nil {
		return uuid.Nil, web.ErrUnauthorized
	}
	user, err := a.verifyWebCredentials(ctx, actor.Username, password, totp)
	if err != nil {
		return uuid.Nil, err
	}
	if user.ID != actor.ID {
		return uuid.Nil, web.ErrUnauthorized
	}
	return uid, nil
}

func passkeyCredentialRequest(ctx context.Context, credential json.RawMessage) (*http.Request, error) {
	if len(credential) < 2 || credential[0] != '{' {
		return nil, web.ErrInvalidInput
	}
	return http.NewRequestWithContext(ctx, http.MethodPost, "/", bytes.NewReader(credential))
}
