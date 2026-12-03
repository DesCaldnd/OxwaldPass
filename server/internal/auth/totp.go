package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	DefaultBackupCodeCount = 10
	backupCodeAlphabet     = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// TOTPSetup holds the generated TOTP enrollment material and single-use backup codes.
type TOTPSetup struct {
	Secret           string
	URL              string
	BackupCodes      []string
	BackupCodeHashes []string
}

// GenerateTOTP creates a new RFC 6238 TOTP secret and 10 single-use backup codes.
func GenerateTOTP(issuer, accountName string) (*TOTPSetup, error) {
	if strings.TrimSpace(issuer) == "" {
		issuer = "OxwaldPass"
	}
	if strings.TrimSpace(accountName) == "" {
		return nil, errors.New("auth: account name must not be empty")
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, fmt.Errorf("auth: generate totp key: %w", err)
	}

	plain, hashes, err := GenerateBackupCodes(DefaultBackupCodeCount)
	if err != nil {
		return nil, err
	}

	return &TOTPSetup{
		Secret:           key.Secret(),
		URL:              key.URL(),
		BackupCodes:      plain,
		BackupCodeHashes: hashes,
	}, nil
}

// VerifyTOTP validates a 6-digit TOTP code against secret at the current time (with ±1 period skew).
func VerifyTOTP(code, secret string) bool {
	return VerifyTOTPAt(code, secret, time.Now())
}

// VerifyTOTPAt validates a 6-digit TOTP code against secret at time t (with ±1 period skew).
func VerifyTOTPAt(code, secret string, t time.Time) bool {
	code = strings.TrimSpace(code)
	secret = strings.TrimSpace(secret)
	if code == "" || secret == "" {
		return false
	}
	valid, err := totp.ValidateCustom(code, secret, t, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return err == nil && valid
}

// GenerateBackupCodes generates count single-use backup codes formatted as XXXX-XXXX
// along with their salted SHA-256 hashes for persistence.
func GenerateBackupCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = DefaultBackupCodeCount
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)

	for i := 0; i < count; i++ {
		code, err := generateSingleBackupCode()
		if err != nil {
			return nil, nil, err
		}
		h, err := hashBackupCode(code)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, code)
		hashes = append(hashes, h)
	}
	return plain, hashes, nil
}

// VerifyBackupCode checks code against stored backup code hashes in constant time.
// If matched, it returns the remaining unconsumed hashes and true.
func VerifyBackupCode(code string, hashes []string) ([]string, bool) {
	normalized := normalizeBackupCode(code)
	if normalized == "" || len(hashes) == 0 {
		return hashes, false
	}

	matchedIdx := -1
	for i, h := range hashes {
		if verifyBackupCodeHash(normalized, h) && matchedIdx == -1 {
			matchedIdx = i
		}
	}
	if matchedIdx == -1 {
		return hashes, false
	}

	remaining := make([]string, 0, len(hashes)-1)
	remaining = append(remaining, hashes[:matchedIdx]...)
	remaining = append(remaining, hashes[matchedIdx+1:]...)
	return remaining, true
}

func generateSingleBackupCode() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("auth: generate backup code: %w", err)
	}
	var b strings.Builder
	b.Grow(9)
	for i, v := range raw {
		if i == 4 {
			b.WriteByte('-')
		}
		b.WriteByte(backupCodeAlphabet[int(v)%len(backupCodeAlphabet)])
	}
	return b.String(), nil
}

func normalizeBackupCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	code = strings.ReplaceAll(code, " ", "")
	return code
}

func hashBackupCode(code string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: backup code salt: %w", err)
	}
	norm := normalizeBackupCode(code)
	digest := computeSaltedBackupDigest(salt, norm)
	return fmt.Sprintf("$sha256$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		hex.EncodeToString(digest)), nil
}

func verifyBackupCodeHash(normalizedCode, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "sha256" {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := hex.DecodeString(parts[3])
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	actual := computeSaltedBackupDigest(salt, normalizedCode)
	return subtle.ConstantTimeCompare(expected, actual) == 1
}

func computeSaltedBackupDigest(salt []byte, normalizedCode string) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(normalizedCode))
	return h.Sum(nil)
}
