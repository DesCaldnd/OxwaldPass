package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestNativeQRProofSeparation(t *testing.T) {
	scanToken, match, choices, err := NativeQRMaterials()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidNativeQRSecret(scanToken) || len(choices) != 3 {
		t.Fatalf("unexpected generated QR materials")
	}
	seen := map[int16]bool{}
	for _, choice := range choices {
		if seen[choice] || choice < 10 || choice > 99 {
			t.Fatalf("invalid choices: %v", choices)
		}
		seen[choice] = true
	}
	if !seen[match] {
		t.Fatal("expected number missing from choices")
	}

	verifier := strings.Repeat("A", 43)
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	if !MatchesNativeQRVerifier(verifier, challenge) ||
		MatchesNativeQRVerifier(scanToken, challenge) ||
		MatchesNativeQRVerifier(verifier+"=", challenge) {
		t.Fatal("invalid verifier acceptance")
	}
	if !MatchesNativeQRScan(scanToken, HashToken(scanToken)) ||
		MatchesNativeQRScan(verifier, HashToken(scanToken)) {
		t.Fatal("invalid scan-token acceptance")
	}
}

func TestNativeQRDeviceSignatureBindsScannedRequest(t *testing.T) {
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := NativeQRSignatureMessage("id", "token", 26, true)
	signature := ed25519.Sign(private, valid)
	if !ed25519.Verify(key, valid, signature) {
		t.Fatal("valid signature was rejected")
	}
	for _, mutated := range [][]byte{
		NativeQRSignatureMessage("other-id", "token", 26, true),
		NativeQRSignatureMessage("id", "other-token", 26, true),
		NativeQRSignatureMessage("id", "token", 56, true),
		NativeQRSignatureMessage("id", "token", 26, false),
	} {
		if ed25519.Verify(key, mutated, signature) {
			t.Fatal("modified approval accepted the original signature")
		}
	}
}
