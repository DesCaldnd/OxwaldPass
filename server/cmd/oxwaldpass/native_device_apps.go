package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	nativeDeviceAppID    = regexp.MustCompile("^[a-z][a-z0-9]*(\\.[a-z][a-z0-9_-]*)+$")
	nativeAndroidPackage = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
)

type nativeDeviceApp struct {
	androidPackage string
	fingerprint    string
	origin         string
	passkeys       *webauthn.WebAuthn
}

func (a *webAdapter) configureNativeDeviceApps(issuer *url.URL, webOrigin string) error {
	if _, err := rand.Read(a.ibookPasskeyDecoyKey[:]); err != nil {
		return err
	}
	if a.cfg.NativeDeviceLoginAppsJSON == "" {
		return nil
	}
	var configured map[string]struct {
		AndroidPackage     string `json:"android_package"`
		AndroidCertificate string `json:"android_cert_sha256"`
	}
	parse := json.NewDecoder(strings.NewReader(a.cfg.NativeDeviceLoginAppsJSON))
	parse.DisallowUnknownFields()
	if !decodeReleaseRequest(parse, &configured) || configured == nil || len(configured) > 50 {
		return errors.New("NATIVE_DEVICE_LOGIN_APPS_JSON must be an object containing native app policies")
	}
	if issuer.Scheme != "https" {
		return errors.New("native device login requires an HTTPS issuer")
	}
	apps := make(map[string]nativeDeviceApp, len(configured))
	packages := map[string]bool{"ru.oxwald.pass": true, "ru.oxwald.oxwaldibook": true}
	// Ecosystem packages can deliberately use the first-party Pass signer.
	// Android authenticates each package through its own Digital Asset Link.
	// Independent signer origins remain exclusive to prevent mixing their apps.
	certificates := map[string]bool{a.ibookFingerprint: true}
	for appID, policy := range configured {
		if !nativeDeviceAppID.MatchString(appID) || len(appID) > 100 || appID == ibookDeviceClientID || appID == "oxwald.pass" {
			return fmt.Errorf("invalid native device login app %q", appID)
		}
		if policy.AndroidPackage == "" && policy.AndroidCertificate == "" {
			apps[appID] = nativeDeviceApp{}
			continue
		}
		fingerprint, origin, err := androidPasskeyTrust(policy.AndroidCertificate)
		if err != nil || !nativeAndroidPackage.MatchString(policy.AndroidPackage) || packages[policy.AndroidPackage] || certificates[fingerprint] {
			return fmt.Errorf("invalid or duplicate Android passkey identity for %s", appID)
		}
		passkeys, err := webauthn.New(&webauthn.Config{
			RPID: issuer.Hostname(), RPDisplayName: "OxwaldPass",
			RPOrigins: []string{webOrigin}, RPOpaqueOrigins: []string{origin},
		})
		if err != nil {
			return err
		}
		apps[appID] = nativeDeviceApp{policy.AndroidPackage, fingerprint, origin, passkeys}
		packages[policy.AndroidPackage] = true
		if fingerprint != a.androidFingerprint {
			certificates[fingerprint] = true
		}
	}
	a.nativeDeviceApps = apps
	return nil
}

func (a *webAdapter) devicePasskeyApp(appID string) nativeDeviceApp {
	if appID == ibookDeviceClientID {
		return nativeDeviceApp{origin: a.ibookPasskeyOrigin, passkeys: a.ibookPasskeys}
	}
	return a.nativeDeviceApps[appID]
}

func (a *webAdapter) NativeAndroidCredentialLinks() []web.AndroidCredentialLink {
	links := make([]web.AndroidCredentialLink, 0, len(a.nativeDeviceApps))
	for _, app := range a.nativeDeviceApps {
		if app.passkeys != nil {
			links = append(links, web.AndroidCredentialLink{PackageName: app.androidPackage, Fingerprint: app.fingerprint})
		}
	}
	slices.SortFunc(links, func(a, b web.AndroidCredentialLink) int {
		return strings.Compare(a.PackageName, b.PackageName)
	})
	return links
}
