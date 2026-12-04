package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type passkeyWebFake struct {
	*fakeBackend
	registered bool
	revoked    bool
}

func (*passkeyWebFake) AndroidPasskeyFingerprint() string { return "11:22:33" }

func (*passkeyWebFake) BeginPasskeyLogin(_ context.Context, identifier string) (*PasskeyCeremony, error) {
	if identifier != "sample" {
		return nil, ErrUnauthorized
	}
	return &PasskeyCeremony{SessionID: "start-id", PublicKey: map[string]string{"challenge": "example"}}, nil
}

func (*passkeyWebFake) FinishPasskeyLogin(_ context.Context, identifier, session, _, _ string, credential json.RawMessage) (*TokenPair, error) {
	if identifier != "sample" || session != "start-id" || string(credential) != `{"id":"sample-key"}` {
		return nil, ErrUnauthorized
	}
	return &TokenPair{AccessToken: "sample-token", ExpiresIn: 900}, nil
}

func (*passkeyWebFake) BeginPasskeyRegistration(_ context.Context, actor User, password, code string) (*PasskeyCeremony, error) {
	if actor.ID != "user-member" || password != "correct-password" || code != "123456" {
		return nil, ErrUnauthorized
	}
	return &PasskeyCeremony{SessionID: "register-id", PublicKey: map[string]string{"challenge": "example"}}, nil
}

func (f *passkeyWebFake) FinishPasskeyRegistration(_ context.Context, actor User, session, name string, credential json.RawMessage) error {
	if actor.ID != "user-member" || session != "register-id" || name != "Laptop" || string(credential) != `{"id":"new-key"}` {
		return ErrInvalidInput
	}
	f.registered = true
	return nil
}

func (f *passkeyWebFake) ListPasskeys(_ context.Context, actor User) ([]PasskeySummary, error) {
	if actor.ID != "user-member" {
		return nil, ErrUnauthorized
	}
	if f.revoked {
		return []PasskeySummary{}, nil
	}
	return []PasskeySummary{{ID: "record-id", Name: "Laptop"}}, nil
}

func (f *passkeyWebFake) RevokePasskey(_ context.Context, actor User, id, password, code string) error {
	if actor.ID != "user-member" || id != "record-id" || password != "correct-password" || code != "123456" {
		return ErrUnauthorized
	}
	f.revoked = true
	return nil
}

func TestPasskeyWebRoutes(t *testing.T) {
	backend := &passkeyWebFake{fakeBackend: newFakeBackend()}
	handler, err := NewHandler(Dependencies{Auth: backend, Admin: backend, Pulse: backend})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}

	root := call(http.MethodGet, "/pass/", "", "")
	if root.Code != http.StatusFound || root.Header().Get("Location") != "/pass/login" {
		t.Fatalf("anonymous root status and location: %d %q", root.Code, root.Header().Get("Location"))
	}
	root = call(http.MethodGet, "/pass", "", "member-token")
	if root.Code != http.StatusFound || root.Header().Get("Location") != "/pulse" {
		t.Fatalf("authenticated root status and location: %d %q", root.Code, root.Header().Get("Location"))
	}
	assetLinks := call(http.MethodGet, "/.well-known/assetlinks.json", "", "")
	if assetLinks.Code != http.StatusOK || !strings.Contains(assetLinks.Body.String(), "ru.oxwald.pass") {
		t.Fatalf("asset links: %d %s", assetLinks.Code, assetLinks.Body)
	}
	const passkey = "/pass/api/v1/auth/passkeys/"
	login := call(http.MethodPost, passkey+"login/start", `{"identifier":"sample"}`, "")
	if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), "start-id") {
		t.Fatalf("login ceremony start: %d %s", login.Code, login.Body)
	}
	login = call(http.MethodPost, passkey+"login/finish", `{"identifier":"sample","session_id":"start-id","credential":{"id":"sample-key"}}`, "")
	if login.Code != http.StatusOK || login.Header().Get("Cache-Control") != "no-store" || len(login.Result().Cookies()) != 1 {
		t.Fatalf("login ceremony finish: %d %s", login.Code, login.Body)
	}
	input := `{"password":"correct-password","totp_code":"123456"}`
	reg := call(http.MethodPost, passkey+"register/start", input, "")
	if reg.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous enrollment status = %d", reg.Code)
	}
	reg = call(http.MethodPost, passkey+"register/start", input, "member-token")
	if reg.Code != http.StatusOK || !strings.Contains(reg.Body.String(), "register-id") {
		t.Fatalf("authenticated enrollment start: %d %s", reg.Code, reg.Body)
	}
	reg = call(http.MethodPost, passkey+"register/finish", `{"session_id":"register-id","name":"Laptop","credential":{"id":"new-key"}}`, "member-token")
	if reg.Code != http.StatusCreated || !backend.registered {
		t.Fatalf("authenticated enrollment finish: %d %s", reg.Code, reg.Body)
	}
	keysPath := strings.TrimSuffix(passkey, "/")
	list := call(http.MethodGet, keysPath, "", "")
	if list.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous list status: %d", list.Code)
	}
	list = call(http.MethodGet, keysPath, "", "member-token")
	if list.Code != http.StatusOK || list.Header().Get("Cache-Control") != "no-store" || !strings.Contains(list.Body.String(), `"id":"record-id"`) {
		t.Fatalf("own keys: %d %s", list.Code, list.Body)
	}
	deletePath := passkey + "record-id"
	revoke := call(http.MethodDelete, deletePath, input, "")
	if revoke.Code != http.StatusUnauthorized || backend.revoked {
		t.Fatalf("anonymous revocation status: %d", revoke.Code)
	}
	revoke = call(http.MethodDelete, deletePath, input, "member-token")
	if revoke.Code != http.StatusNoContent || !backend.revoked {
		t.Fatalf("authenticated revocation: %d %s", revoke.Code, revoke.Body)
	}
	list = call(http.MethodGet, keysPath, "", "member-token")
	if list.Code != http.StatusOK || strings.TrimSpace(list.Body.String()) != `{"passkeys":[]}` {
		t.Fatalf("empty list following revoke: %d %s", list.Code, list.Body)
	}
}

func TestSafeNextURLRejectsExternalReturnPaths(t *testing.T) {
	const fallback = "/pulse"
	for _, path := range []string{"//example.test", "https://example.test", `/\example.test`, "/%5Cexample.test"} {
		if got := safeNextURL(path, fallback); got != fallback {
			t.Errorf("unsafe path %q accepted as %q", path, got)
		}
	}
	const local = "/pass/consent?challenge=sample"
	if got := safeNextURL(local, fallback); got != local {
		t.Errorf("local path %q became %q", local, got)
	}
}
