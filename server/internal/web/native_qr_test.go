package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeNativeQR struct {
	*fakeBackend
	pollCount int
}

func (f *fakeNativeQR) StartNativeQR(context.Context, NativeQRStart) (*NativeQRStarted, error) {
	return &NativeQRStarted{ID: "test-qr", ScanToken: "test-scan", ExpectedNumber: 26}, nil
}

func (f *fakeNativeQR) InspectNativeQR(context.Context, NativeQRScan) (*NativeQRDetails, error) {
	return &NativeQRDetails{Choices: []int16{26, 43, 82}}, nil
}

func (f *fakeNativeQR) ApproveNativeQR(context.Context, string, string, NativeQRApproval) (string, error) {
	return "approved", nil
}

func (f *fakeNativeQR) PollNativeQR(context.Context, NativeQRPoll, string, string) (*NativeQRStatus, error) {
	f.pollCount++
	return &NativeQRStatus{
		State:  "approved",
		Tokens: &TokenPair{AccessToken: "fixture-access", RefreshToken: "fixture-refresh", ExpiresIn: 900},
	}, nil
}

func TestNativeQRRoutes(t *testing.T) {
	f := &fakeNativeQR{fakeBackend: newFakeBackend()}
	const issuer = "https://oxwald.ru/pass"
	h, err := NewHandler(Dependencies{Auth: f, Admin: f, Pulse: f, IssuerURL: issuer})
	if err != nil {
		t.Fatal(err)
	}
	start := doJSON(h, http.MethodPost, issuer+"/api/v1/auth/qr/start", "", NativeQRStart{RenderQR: true})
	var result NativeQRStarted
	if start.Code != http.StatusCreated || start.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(start.Body.Bytes(), &result) != nil {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	raw, err := base64.StdEncoding.DecodeString(result.ImagePNG)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
		t.Fatalf("invalid QR image: %v", err)
	}
	inspect := doJSON(h, http.MethodPost, issuer+"/api/v1/auth/qr/inspect", "", NativeQRScan{})
	if inspect.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous inspect: %d", inspect.Code)
	}
	approve := doJSON(h, http.MethodPost, issuer+"/api/v1/auth/qr/approve", "owner-token", NativeQRApproval{})
	if approve.Code != http.StatusOK {
		t.Fatalf("authenticated approve: %d", approve.Code)
	}

	browserPoll := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, issuer+"/api/v1/auth/qr/poll",
			strings.NewReader(`{"browser_session":true}`))
		req.Header.Set("Origin", origin)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		return res
	}
	if blocked := browserPoll("https://different.example"); blocked.Code != http.StatusForbidden || f.pollCount != 0 {
		t.Fatalf("cross-origin browser poll was not rejected before consumption: %d", blocked.Code)
	}
	if native := doJSON(h, http.MethodPost, issuer+"/api/v1/auth/qr/poll", "", NativeQRPoll{}); native.Code != 200 ||
		native.Header().Get("Set-Cookie") != "" || !strings.Contains(native.Body.String(), "fixture-refresh") {
		t.Fatalf("invalid native response: %d %s", native.Code, native.Body)
	}
	if browser := browserPoll("https://oxwald.ru"); browser.Code != 200 ||
		!strings.Contains(browser.Header().Get("Set-Cookie"), "HttpOnly") ||
		!strings.Contains(browser.Header().Get("Set-Cookie"), "Secure") ||
		strings.Contains(browser.Body.String(), "fixture-refresh") {
		t.Fatalf("invalid browser response: %d %s", browser.Code, browser.Body)
	}
}
