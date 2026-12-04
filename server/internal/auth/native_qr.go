package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// NativeQRMaterials returns a distinct scan secret and randomly ordered choices.
func NativeQRMaterials() (string, int16, []int16, error) {
	scanToken, err := RandomToken(32)
	if err != nil {
		return "", 0, nil, err
	}
	match, _, choices, err := generateNumberMatchingChoices()
	if err != nil {
		return "", 0, nil, err
	}
	display := make([]int16, len(choices))
	for i, number := range choices {
		display[i] = int16(number)
	}
	return scanToken, match, display, nil
}

// ValidNativeQRSecret accepts the canonical base64url form of 32 random bytes.
func ValidNativeQRSecret(secret string) bool {
	if len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	return err == nil && len(raw) == 32
}

func MatchesNativeQRScan(token, hash string) bool {
	return ValidNativeQRSecret(token) && subtle.ConstantTimeCompare([]byte(HashToken(token)), []byte(hash)) == 1
}

func MatchesNativeQRVerifier(verifier, challenge string) bool {
	if !ValidNativeQRSecret(verifier) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(challenge)) == 1
}

// NativeQRSignatureMessage binds the device approval to the scanned secret.
func NativeQRSignatureMessage(id, token string, number int16, approve bool) []byte {
	return []byte(fmt.Sprintf("oxwald-native-qr:v1:%s:%s:%d:%t", id, token, number, approve))
}
