package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
)

func TestConfiguredNativeDeviceAppTrust(t *testing.T) {
	const appID = "oxwald.buffer"
	valid := fmt.Sprintf(`{"oxwald.buffer":{"android_package":"ru.oxwald.buffer","android_cert_sha256":%q},"oxwald.desktop":{}}`, strings.Repeat("fc", 32))
	cfg := config.Config{
		IssuerURL:                 "https://oxwald.ru/pass",
		WebAuthnAndroidSHA256:     strings.Repeat("fc", 32),
		WebAuthnIBookSHA256:       config.DefaultIBookAndroidSHA256,
		NativeDeviceLoginAppsJSON: valid,
	}
	adapter := &webAdapter{cfg: cfg}
	if err := adapter.configurePasskeys(); err != nil {
		t.Fatal(err)
	}
	buffer := adapter.devicePasskeyApp(appID)
	ibook := adapter.devicePasskeyApp(ibookDeviceClientID)
	if buffer.passkeys == nil || ibook.passkeys == nil || buffer.origin == ibook.origin ||
		buffer.fingerprint != adapter.androidFingerprint ||
		!strings.HasPrefix(buffer.origin, "android:apk-key-hash:") {
		t.Fatal("configured Android verifier was not isolated from IBook")
	}
	if adapter.devicePasskeyApp("oxwald.desktop").passkeys != nil ||
		adapter.devicePasskeyApp("unauthorized.client").passkeys != nil {
		t.Fatal("configured password-only or unregistered app can serve passkey requests")
	}
	links := adapter.NativeAndroidCredentialLinks()
	if len(links) != 1 || links[0].PackageName != "ru.oxwald.buffer" ||
		links[0].Fingerprint != strings.Repeat("FC:", 31)+"FC" {
		t.Fatalf("unexpected Digital Asset Links identity: %+v", links)
	}
	for name, policy := range map[string]string{
		"incomplete identity":          `{"oxwald.buffer":{"android_package":"ru.oxwald.buffer"}}`,
		"existing Android package":     strings.ReplaceAll(valid, "ru.oxwald.buffer", "ru.oxwald.pass"),
		"existing Android certificate": strings.ReplaceAll(valid, strings.Repeat("fc", 32), config.DefaultIBookAndroidSHA256),
		"existing IBook app":           strings.Replace(valid, "oxwald.buffer", ibookDeviceClientID, 1),
		"unknown field":                `{"oxwald.buffer":{"web_origin":"https://example.invalid"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg.NativeDeviceLoginAppsJSON = policy
			adapter := &webAdapter{cfg: cfg}
			if err := adapter.configurePasskeys(); err == nil {
				t.Fatal("invalid native app policy was accepted")
			}
		})
	}
}
