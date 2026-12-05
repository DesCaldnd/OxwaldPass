package ecosystem

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

func TestUnifiedPushTopic(t *testing.T) {
	const issuer = "https://oxwald.ru/pass"
	const topic = "up1ab2CD3e4F-g"
	for _, endpoint := range []string{
		"https://oxwald.ru/ntfy/" + topic + "?up=1",
		"https://OXWALD.RU/ntfy/" + topic,
	} {
		got, ok := UnifiedPushTopic(issuer, endpoint)
		if !ok || got != topic {
			t.Errorf("trusted endpoint resolved to %q, valid=%t", got, ok)
		}
	}
	for _, endpoint := range []string{
		"http://oxwald.ru/ntfy/" + topic,
		"https://ntfy.sh/ntfy/" + topic,
		"https://oxwald.ru.evil.invalid/ntfy/" + topic,
		"https://oxwald.ru:8080/ntfy/" + topic,
		"https://ntfy.sh@oxwald.ru/ntfy/" + topic,
		"https://oxwald.ru/" + topic,
		"https://oxwald.ru/ntfy/other1ab2CD3e4F-g",
		"https://oxwald.ru/ntfy/upshort",
		"https://oxwald.ru/ntfy/" + topic + "/json",
		"https://oxwald.ru/ntfy/%75p1ab2CD3e4F-g",
		"https://oxwald.ru/ntfy/" + topic + "?up=1&auth=encoded",
		"https://oxwald.ru/ntfy/" + topic + "#",
	} {
		if _, ok := UnifiedPushTopic(issuer, endpoint); ok {
			t.Errorf("accepted invalid endpoint: %s", endpoint)
		}
	}
}

func TestReleasePushOnlyUsesRegisteredAndroidTopics(t *testing.T) {
	const topic = "up1ab2CD3e4F-g"
	store := newMemEcoStore()
	userID := uuid.New()
	store.ntfyTopics[userID] = []string{"normal-wakeup"}
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	if _, err := rand.Read(auth); err != nil {
		t.Fatal(err)
	}
	subscription := ReleasePushSubscription{
		Topic:  topic,
		P256DH: base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
		Auth:   base64.RawURLEncoding.EncodeToString(auth),
	}
	store.releasePushSubscriptions[userID] = []ReleasePushSubscription{
		subscription, {Topic: "up../../unexpected"}, {Topic: "upInvalidKeyTest"},
	}
	store.releasePushSubscriptions[uuid.New()] = []ReleasePushSubscription{{Topic: "upDifferentTopic"}}

	notice := NotificationRecord{
		ID: uuid.New(), UserID: userID, AppID: "oxwald.ibook", Priority: "NORMAL",
		Title: "Доступно обновление OxwaldIBook", Body: "Do not send inbox data to ntfy",
	}
	var releases, wakeups int
	publisher := &http.Client{Transport: handlerRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Host != "ntfy.local" {
			t.Errorf("wrong publish destination: %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/normal-wakeup":
			wakeups++
			if r.Header.Get("X-UnifiedPush") != "" {
				t.Error("standard wake-up used UnifiedPush transport")
			}
		case "/" + topic:
			releases++
			if r.Header.Get("X-UnifiedPush") != "1" || r.Header.Get("Content-Encoding") != "aes128gcm" {
				t.Error("release notification needs encrypted UnifiedPush transport")
			}
			ciphertext, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(ciphertext, []byte(notice.Title)) || json.Valid(ciphertext) {
				t.Fatal("ntfy must not receive plaintext")
			}
			decoder := json.NewDecoder(bytes.NewReader(decryptReleasePush(t, ciphertext, privateKey, auth)))
			decoder.DisallowUnknownFields()
			var event releasePushPayload
			if err := decoder.Decode(&event); err != nil {
				t.Errorf("invalid release payload: %v", err)
			}
			want := releasePushPayload{"oxwald_release", notice.ID, notice.AppID, "1.2.2", notice.Title}
			if event != want {
				t.Errorf("got %+v, want %+v", event, want)
			}
		default:
			t.Errorf("unexpected topic: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	})}}
	svc := NewNotifyService(store, WithNtfyClient(NewNtfyClient("http://ntfy.local", publisher)))
	svc.DeliverStoredNotification(t.Context(), notice)
	svc.DeliverStoredReleaseNotification(t.Context(), notice, false, "1.2.2")
	svc.DeliverStoredReleaseNotification(t.Context(), notice, true, "1.2.2")
	if wakeups != 3 || releases != 1 {
		t.Errorf("got %d wakeups and %d release pushes", wakeups, releases)
	}
}

// The phone performs this independent RFC 8291 receive path in the connector.
func decryptReleasePush(t *testing.T, data []byte, receiver *ecdh.PrivateKey, auth []byte) []byte {
	t.Helper()
	const headerSize = 86
	if len(data) <= headerSize || len(data) > 4096 || data[20] != 65 {
		t.Fatalf("unexpected encrypted record size %d", len(data))
	}
	sender, err := ecdh.P256().NewPublicKey(data[21:headerSize])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := receiver.ECDH(sender)
	if err != nil {
		t.Fatal(err)
	}
	info := "WebPush: info\x00" + string(receiver.PublicKey().Bytes()) + string(sender.Bytes())
	ikm, err := hkdf.Key(sha256.New, shared, auth, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, ikm, data[:16], "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hkdf.Key(sha256.New, ikm, data[:16], "Content-Encoding: nonce\x00", 12)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, data[headerSize:], nil)
	if err != nil {
		t.Fatal(err)
	}
	plain = bytes.TrimRight(plain, "\x00")
	if len(plain) == 0 || plain[len(plain)-1] != 2 {
		t.Fatal("missing final record delimiter")
	}
	return plain[:len(plain)-1]
}
