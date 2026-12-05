package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
)

const androidBrokerRedirect = "oxwald-sso://android"

func (a *webAdapter) BeginNativeConsent(ctx context.Context, userID, sessionID string, req web.NativeConsentRequest) (*web.ConsentChallenge, error) {
	digest, err := base64.RawURLEncoding.Strict().DecodeString(req.CodeChallenge)
	if err != nil || len(digest) != 32 || req.CodeChallengeMethod != "S256" {
		return nil, fmt.Errorf("%w: PKCE S256 code challenge is required", web.ErrInvalidInput)
	}
	broker := req.RedirectURI == androidBrokerRedirect || req.RedirectURI == "oxwald-sso://desktop"
	redirect, redirectErr := url.Parse(req.RedirectURI)
	if !broker && (redirectErr != nil || redirect.Scheme != "https" || redirect.Host == "" ||
		redirect.User != nil || redirect.Fragment != "") {
		return nil, fmt.Errorf("%w: invalid native redirect URI", web.ErrInvalidInput)
	}
	if len(req.ClientID) == 0 || len(req.ClientID) > 255 || len(req.Scopes) > 64 || len(req.Nonce) > 1024 {
		return nil, web.ErrInvalidInput
	}
	app, err := a.oidcStore.GetApp(ctx, req.ClientID)
	if errors.Is(err, oidc.ErrNotFound) {
		return nil, fmt.Errorf("%w: unknown client ID", web.ErrInvalidInput)
	}
	if err != nil {
		return nil, err
	}
	if (broker && app.Tier != oidc.TierEcosystem) || !slices.Contains(app.RedirectURIs, req.RedirectURI) {
		return nil, web.ErrForbidden
	}
	if app.AppID == ibookDeviceClientID && req.RedirectURI == androidBrokerRedirect {
		if app.ClientSecretHash != "" {
			return nil, web.ErrForbidden
		}
		if len(req.Scopes) != 3 || !slices.Contains(req.Scopes, "openid") ||
			!slices.Contains(req.Scopes, "profile") || !slices.Contains(req.Scopes, "email") {
			return nil, fmt.Errorf("%w: Android OxwaldIBook consent requires openid, profile and email", web.ErrInvalidInput)
		}
	}
	if _, configured := a.nativeDeviceApps[app.AppID]; configured && broker {
		if app.ClientSecretHash != "" {
			return nil, web.ErrForbidden
		}
		for _, required := range []string{"openid", "profile", "email"} {
			if !slices.Contains(req.Scopes, required) {
				return nil, fmt.Errorf("%w: native consent requires openid, profile and email", web.ErrInvalidInput)
			}
		}
		for _, scope := range req.Scopes {
			if !slices.Contains(app.AllowedScopes, scope) {
				return nil, fmt.Errorf("%w: scope %q is unavailable", web.ErrInvalidInput, scope)
			}
		}
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	if err := oidc.ValidateScopesForTier(app.Tier, scopes); err != nil {
		return nil, fmt.Errorf("%w: %w", web.ErrInvalidInput, err)
	}
	for _, scope := range scopes {
		if len(scope) > 128 || strings.TrimSpace(scope) != scope ||
			(len(app.AllowedScopes) > 0 && !slices.Contains(app.AllowedScopes, scope)) {
			return nil, fmt.Errorf("%w: scope %q is unavailable", web.ErrInvalidInput, scope)
		}
	}

	name := app.AppID
	if a.appsStore != nil {
		if record, err := a.appsStore.GetApp(ctx, app.AppID); err == nil && record.Manifest.GetName() != "" {
			name = record.Manifest.GetName()
		}
	}
	challenge := web.ConsentChallenge{
		ChallengeID:     db.NewUUIDv7().String(),
		ClientID:        app.AppID,
		AppName:         name,
		AppTier:         web.AppTier(app.Tier),
		RedirectURI:     req.RedirectURI,
		RequestedScopes: describeScopes(scopes),
	}
	a.consentMu.Lock()
	defer a.consentMu.Unlock()
	now := time.Now().UTC()
	a.pruneExpiredConsentsLocked(now)
	pending := 0
	for _, c := range a.consents {
		if c.NativeSessionID == sessionID {
			pending++
		}
	}
	if pending >= 8 || len(a.consents) >= 4096 {
		return nil, fmt.Errorf("%w: too many pending consent requests", web.ErrConflict)
	}
	a.consents[challenge.ChallengeID] = pendingConsent{
		Challenge:           challenge,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		Nonce:               req.Nonce,
		ExpiresAt:           now.Add(2 * time.Minute),
		NativeUserID:        userID,
		NativeSessionID:     sessionID,
	}
	return &challenge, nil
}

func (a *webAdapter) CompleteNativeConsent(ctx context.Context, userID, sessionID, challengeID string, approved bool) (string, error) {
	a.consentMu.Lock()
	a.pruneExpiredConsentsLocked(time.Now().UTC())
	pending, ok := a.consents[challengeID]
	if ok && pending.NativeUserID == userID && pending.NativeSessionID == sessionID && sessionID != "" {
		delete(a.consents, challengeID)
	} else {
		ok = false
	}
	a.consentMu.Unlock()
	if !ok {
		return "", web.ErrNotFound
	}
	if !approved {
		return "", nil
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		return "", web.ErrUnauthorized
	}
	scopes := make([]string, 0, len(pending.Challenge.RequestedScopes))
	for _, scope := range pending.Challenge.RequestedScopes {
		scopes = append(scopes, scope.Name)
	}
	code, err := a.oidcProvider.IssueAuthorizationCode(ctx, oidc.AuthorizeInput{
		ClientID:            pending.Challenge.ClientID,
		UserID:              uid,
		RedirectURI:         pending.Challenge.RedirectURI,
		Scopes:              scopes,
		CodeChallenge:       pending.CodeChallenge,
		CodeChallengeMethod: pending.CodeChallengeMethod,
		Nonce:               pending.Nonce,
	})
	if err != nil {
		return "", fmt.Errorf("%w: %w", web.ErrInvalidInput, err)
	}
	return code, nil
}
