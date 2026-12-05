package fcm

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSendDataOnlyAndroidMessage(t *testing.T) {
	const endpoint = "https://fcm.googleapis.com/v1/projects/test-firebase-project/messages:send"
	const token = "test:registration-token"
	client := Client{endpoint: endpoint, httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != endpoint || req.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request %s %s", req.Method, req.URL)
		}
		if _, ok := req.Context().Deadline(); !ok {
			t.Fatal("send has no deadline")
		}
		var payload struct {
			Message struct {
				Token   string
				Data    map[string]string
				Android map[string]string
			}
		}
		decoder := json.NewDecoder(req.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.Message.Token != token || payload.Message.Data["type"] != "oxwald_release" ||
			payload.Message.Android["priority"] != "high" || payload.Message.Android["ttl"] != "86400s" {
			t.Fatalf("unexpected FCM payload: %+v", payload)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}}
	if err := client.Send(t.Context(), token, map[string]string{"type": "oxwald_release"}); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyStructuredUnregisteredErrorRetiresFCMToken(t *testing.T) {
	const echoedToken = "test:echoed-secret"
	const typedError = `{"error":{"details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`
	for _, tc := range []struct {
		Name         string
		Status       int
		Body         string
		Unregistered bool
	}{
		{"unregistered", http.StatusNotFound, typedError, true},
		{"wrong status", http.StatusServiceUnavailable, typedError, false},
		{"generic not found", http.StatusNotFound, `{"error":{"status":"NOT_FOUND","message":"` + echoedToken + `"}}`, false},
		{"different detail", http.StatusNotFound, strings.Replace(typedError, fcmErrorType, "unrelated.type", 1), false},
		{"sender mismatch", http.StatusForbidden, strings.Replace(typedError, "UNREGISTERED", "SENDER_ID_MISMATCH", 1), false},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			client := Client{endpoint: "https://fcm.googleapis.com/fixture", httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.Status, Body: io.NopCloser(strings.NewReader(tc.Body))}, nil
			})}}
			err := client.Send(t.Context(), echoedToken, nil)
			if err == nil || errors.Is(err, ErrUnregistered) != tc.Unregistered || strings.Contains(err.Error(), echoedToken) {
				t.Fatalf("unexpected FCM error: %v", err)
			}
		})
	}
}

func TestFCMCredentialsRequireServiceAccountForConfiguredProject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firebase-credentials.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"type":"authorized_user","project_id":"test-firebase-project"}`)
	if _, err := NewClient(t.Context(), "test-firebase-project", path); err == nil {
		t.Fatal("accepted non-service-account credentials")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	account := map[string]string{
		"type": "service_account", "project_id": "test-firebase-project",
		"client_email": "fixture`test-firebase-project.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})),
	}
	content, err := json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	write(string(content))
	if _, err := NewClient(t.Context(), "different-project", path); err == nil {
		t.Fatal("accepted credentials from a different project")
	}
	c, err := NewClient(t.Context(), "test-firebase-project", path)
	if err != nil || c.endpoint != "https://fcm.googleapis.com/v1/projects/test-firebase-project/messages:send" {
		t.Fatalf("could not initialize fixture FCM client: %v", err)
	}
}
