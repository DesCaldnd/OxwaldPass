package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type vaultUsageStub struct {
	users []string
}

func (s *vaultUsageStub) VaultUsage(_ context.Context, userID string) (VaultUsage, error) {
	s.users = append(s.users, userID)
	return VaultUsage{
		UsedBytes:  12,
		QuotaBytes: 100,
		Apps:       []VaultAppUsage{{AppID: "player", Name: "OxwaldPlayer", UsedBytes: 12, BlobCount: 1}},
	}, nil
}

func TestVaultUsageUsesOnlyAuthenticatedPrincipal(t *testing.T) {
	backend := newFakeBackend()
	usage := &vaultUsageStub{}
	app, err := NewHandler(Dependencies{Auth: backend, Admin: backend, Pulse: backend, VaultUsage: usage})
	if err != nil {
		t.Fatal(err)
	}

	const endpoint = "/pass/api/v1/vault/usage?user_id=user-owner"
	recorder := httptest.NewRecorder()
	app.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, endpoint, nil))
	if recorder.Code != http.StatusUnauthorized || len(usage.users) != 0 {
		t.Fatalf("unauthenticated usage: status %d, backend calls %d", recorder.Code, len(usage.users))
	}

	request := httptest.NewRequest(http.MethodGet, endpoint, nil)
	request.Header.Set("Authorization", "Bearer member-token")
	recorder = httptest.NewRecorder()
	app.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || len(usage.users) != 1 || usage.users[0] != "user-member" {
		t.Fatalf("authenticated usage: status %d, backend users %v", recorder.Code, usage.users)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected no-store cache policy, got %q", got)
	}
	var response VaultUsage
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.UsedBytes != 12 || response.QuotaBytes != 100 || len(response.Apps) != 1 || response.Apps[0].AppID != "player" {
		t.Fatalf("unexpected usage: %+v", response)
	}
}
