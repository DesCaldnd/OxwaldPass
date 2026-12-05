package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
)

func TestNativeDeviceQRConfirmsConfiguredReceivingAppPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "native_app_qr_")
	store := oidc.NewPGStore(pool)
	const appID = "oxwald.buffer"
	user, device, session := uuid.New(), uuid.New(), uuid.New()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO apps (app_id, tier, allowed_scopes)
VALUES ($1, 'ECOSYSTEM', ARRAY['openid','devices:write']),
       ($2, 'ECOSYSTEM', ARRAY['openid']),
       ('third.party', 'EXTERNAL', ARRAY['openid'])`, appID, builtinPassAppID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, 'approver', 'approver@example.invalid')", user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO devices (id, user_id, name, platform, ed25519_pub)
VALUES ($1, $2, 'Pass fixture', 'ANDROID', $3)`, device, user, []byte(public)); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := store.CreateSession(ctx, oidc.SessionRecord{
		ID: session, UserID: user, DeviceID: &device, AppID: builtinPassAppID, RefreshTokenHash: "fixture-pass-refresh",
		Scopes: []string{"openid"}, SlidingExpiresAt: now.Add(time.Hour), CreatedAt: now, LastRefreshedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for i, entry := range []struct{ code, app string }{
		{"BCDF-GHJL", appID}, {"NPQR-STVW", appID}, {"WXZB-CDFG", "third.party"},
	} {
		if err := store.CreateDeviceCode(ctx, oidc.DeviceCodeRecord{
			DeviceCodeHash: strings.Repeat(string(rune('a'+i)), 64), UserCode: entry.code,
			AppID: entry.app, Scopes: []string{"openid"}, Status: oidc.DeviceStatusPending,
			ExpiresAt: now.Add(time.Minute), IntervalSec: 5, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	adapter := &webAdapter{pool: pool, oidcStore: store, nativeDeviceApps: map[string]nativeDeviceApp{appID: {}}}
	if _, err := adapter.InspectNativeDeviceQR(ctx, "WXZB-CDFG", nativeDeviceQRChallenge(strings.Repeat("c", 64))); !errors.Is(err, web.ErrDeviceCodeInvalid) {
		t.Fatalf("unconfigured external grant exposed: %v", err)
	}
	proof := nativeDeviceQRChallenge(strings.Repeat("a", 64))
	if _, err := adapter.InspectNativeDeviceQR(ctx, "BCDF-GHJL", strings.Repeat("b", 64)); !errors.Is(err, web.ErrDeviceCodeInvalid) {
		t.Fatalf("short code without matching proof revealed the grant: %v", err)
	}
	first, err := adapter.InspectNativeDeviceQR(ctx, "BCDF-GHJL", proof)
	if err != nil || first.ClientID != appID {
		t.Fatalf("Buffer grant not available: %v", err)
	}
	second, err := adapter.InspectNativeDeviceQR(ctx, "NPQR-STVW", nativeDeviceQRChallenge(strings.Repeat("b", 64)))
	if err != nil || second.ProofChallenge == first.ProofChallenge {
		t.Fatalf("distinct grant challenge unavailable: %v", err)
	}
	decision := web.NativeDeviceQRDecision{
		UserCode: first.UserCode, DeviceID: device.String(), ClientID: first.ClientID,
		ProofChallenge: first.ProofChallenge, Approve: true,
	}
	decision.Signature = ed25519.Sign(private, nativeDeviceQRMessage(session, decision))
	altered := decision
	altered.UserCode, altered.ProofChallenge = second.UserCode, second.ProofChallenge
	if _, err := adapter.DecideNativeDeviceQR(ctx, user.String(), session.String(), altered); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("approval proof was accepted for another device grant: %v", err)
	}
	altered = decision
	altered.Approve = false
	if _, err := adapter.DecideNativeDeviceQR(ctx, user.String(), session.String(), altered); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("approval proof could be turned into denial: %v", err)
	}
	if result, err := adapter.DecideNativeDeviceQR(ctx, user.String(), session.String(), decision); err != nil || result != "approved" {
		t.Fatalf("legitimate approval rejected: %s %v", result, err)
	}
	rec, err := store.GetDeviceCodeByUserCode(ctx, first.UserCode)
	if err != nil || rec.Status != oidc.DeviceStatusApproved || rec.UserID == nil || *rec.UserID != user || rec.DeviceID != nil {
		t.Fatalf("grant did not preserve approver account and independent receiving device: %+v %v", rec, err)
	}
	if _, err := adapter.DecideNativeDeviceQR(ctx, user.String(), session.String(), decision); !errors.Is(err, web.ErrDeviceCodeInvalid) {
		t.Fatalf("approval proof replay was accepted: %v", err)
	}
}
