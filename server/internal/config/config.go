package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultListenAddr          = ":8080"
	DefaultIssuerURL           = "https://oxwald.ru/pass"
	DefaultPulseURL            = "https://oxwald.ru/pulse"
	DefaultNtfyURL             = "http://ntfy:80"
	DefaultNotifyBotURL        = "http://notify-bot.server-services.svc.cluster.local:8080"
	DefaultDatabaseURL         = "postgres://oxwaldpass:oxwaldpass@localhost:5432/oxwaldpass?sslmode=disable"
	DefaultHDDStorageDir       = "/mnt/hdd/oxwaldpass"
	DefaultSessionSlidingDays  = 180
	DefaultAccessTokenTTLMin   = 15
	DefaultOfflinePassportDays = 30
	DefaultPulseGlobalMB       = 2048
	DefaultPulseAppMB          = 512
	DefaultPulseUserMB         = 512
	DefaultVaultUserMB         = 500
	DefaultIBookAndroidSHA256  = "99167af34c5994925f657e7578d4be859fd19d31c14defcb516e99bc3b002f30"
)

// Config holds runtime configuration for the OxwaldPass server.
type Config struct {
	ListenAddr   string
	IssuerURL    string
	PulseURL     string
	NtfyURL      string
	NotifyBotURL string

	FirebaseProjectID       string
	FirebaseCredentialsFile string

	DatabaseURL   string
	HDDStorageDir string
	RedisURL      string

	SigningKeySeed              string
	WebAuthnAndroidSHA256       string
	WebAuthnIBookSHA256         string
	AppReleaseTrustJSON         string
	NativeDeviceLoginAppsJSON   string
	GitHubReleasePublishersJSON string

	SessionSlidingDays  int
	AccessTokenTTLMin   int
	OfflinePassportDays int

	PulseDefaultGlobalMB int64
	PulseDefaultAppMB    int64
	PulseDefaultUserMB   int64
	VaultDefaultUserMB   int64
}

// Load reads configuration from the process environment and validates it.
func Load() (Config, error) {
	return LoadFrom(os.LookupEnv)
}

// LoadFrom reads configuration using the provided lookup function and validates it.
func LoadFrom(lookup func(string) (string, bool)) (Config, error) {
	cfg := Config{
		ListenAddr:           DefaultListenAddr,
		IssuerURL:            DefaultIssuerURL,
		PulseURL:             DefaultPulseURL,
		NtfyURL:              DefaultNtfyURL,
		NotifyBotURL:         DefaultNotifyBotURL,
		DatabaseURL:          DefaultDatabaseURL,
		HDDStorageDir:        DefaultHDDStorageDir,
		SessionSlidingDays:   DefaultSessionSlidingDays,
		AccessTokenTTLMin:    DefaultAccessTokenTTLMin,
		OfflinePassportDays:  DefaultOfflinePassportDays,
		PulseDefaultGlobalMB: DefaultPulseGlobalMB,
		PulseDefaultAppMB:    DefaultPulseAppMB,
		PulseDefaultUserMB:   DefaultPulseUserMB,
		VaultDefaultUserMB:   DefaultVaultUserMB,
		WebAuthnIBookSHA256:  DefaultIBookAndroidSHA256,
	}

	if v, ok := lookup("LISTEN_ADDR"); ok {
		cfg.ListenAddr = strings.TrimSpace(v)
	}
	if v, ok := lookup("ISSUER_URL"); ok {
		cfg.IssuerURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("PULSE_URL"); ok {
		cfg.PulseURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("NTFY_URL"); ok {
		cfg.NtfyURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("NOTIFY_BOT_URL"); ok {
		cfg.NotifyBotURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("FIREBASE_PROJECT_ID"); ok {
		cfg.FirebaseProjectID = strings.TrimSpace(v)
	}
	if v, ok := lookup("FIREBASE_CREDENTIALS_FILE"); ok {
		cfg.FirebaseCredentialsFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("DATABASE_URL"); ok {
		cfg.DatabaseURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("HDD_STORAGE_DIR"); ok {
		cfg.HDDStorageDir = strings.TrimSpace(v)
	}
	if v, ok := lookup("REDIS_URL"); ok {
		cfg.RedisURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("SIGNING_KEY_SEED"); ok {
		cfg.SigningKeySeed = strings.TrimSpace(v)
	}
	if v, ok := lookup("WEBAUTHN_ANDROID_SHA256"); ok {
		cfg.WebAuthnAndroidSHA256 = strings.TrimSpace(v)
	}
	if v, ok := lookup("WEBAUTHN_IBOOK_ANDROID_SHA256"); ok {
		cfg.WebAuthnIBookSHA256 = strings.TrimSpace(v)
	}
	if v, ok := lookup("GITHUB_RELEASE_PUBLISHERS_JSON"); ok {
		cfg.GitHubReleasePublishersJSON = strings.TrimSpace(v)
	}
	if v, ok := lookup("NATIVE_DEVICE_LOGIN_APPS_JSON"); ok {
		cfg.NativeDeviceLoginAppsJSON = strings.TrimSpace(v)
	}
	if v, ok := lookup("APP_RELEASE_TRUST_JSON"); ok {
		cfg.AppReleaseTrustJSON = strings.TrimSpace(v)
	}

	var err error
	if cfg.SessionSlidingDays, err = parseIntEnv(lookup, "SESSION_SLIDING_DAYS", cfg.SessionSlidingDays); err != nil {
		return Config{}, err
	}
	if cfg.AccessTokenTTLMin, err = parseIntEnv(lookup, "ACCESS_TOKEN_TTL_MIN", cfg.AccessTokenTTLMin); err != nil {
		return Config{}, err
	}
	if cfg.OfflinePassportDays, err = parseIntEnv(lookup, "OFFLINE_PASSPORT_DAYS", cfg.OfflinePassportDays); err != nil {
		return Config{}, err
	}
	if cfg.PulseDefaultGlobalMB, err = parseInt64Env(lookup, "PULSE_DEFAULT_GLOBAL_MB", cfg.PulseDefaultGlobalMB); err != nil {
		return Config{}, err
	}
	if cfg.PulseDefaultAppMB, err = parseInt64Env(lookup, "PULSE_DEFAULT_APP_MB", cfg.PulseDefaultAppMB); err != nil {
		return Config{}, err
	}
	if cfg.PulseDefaultUserMB, err = parseInt64Env(lookup, "PULSE_DEFAULT_USER_MB", cfg.PulseDefaultUserMB); err != nil {
		return Config{}, err
	}
	if cfg.VaultDefaultUserMB, err = parseInt64Env(lookup, "VAULT_DEFAULT_USER_MB", cfg.VaultDefaultUserMB); err != nil {
		return Config{}, err
	}

	cfg.IssuerURL = strings.TrimRight(cfg.IssuerURL, "/")
	cfg.PulseURL = strings.TrimRight(cfg.PulseURL, "/")
	cfg.NtfyURL = strings.TrimRight(cfg.NtfyURL, "/")
	cfg.NotifyBotURL = strings.TrimRight(cfg.NotifyBotURL, "/")

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that all required configuration fields are present and well-formed.
func (c Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.ListenAddr) == "" {
		errs = append(errs, errors.New("LISTEN_ADDR must not be empty"))
	}
	if err := validateHTTPURL("ISSUER_URL", c.IssuerURL); err != nil {
		errs = append(errs, err)
	}
	if c.WebAuthnAndroidSHA256 != "" {
		digest, err := hex.DecodeString(strings.ReplaceAll(c.WebAuthnAndroidSHA256, ":", ""))
		if err != nil || len(digest) != 32 {
			errs = append(errs, errors.New("WEBAUTHN_ANDROID_SHA256 must encode a 32-byte certificate fingerprint"))
		}
	}
	if c.WebAuthnIBookSHA256 != "" {
		ibook := strings.ReplaceAll(c.WebAuthnIBookSHA256, ":", "")
		digest, err := hex.DecodeString(ibook)
		if err != nil || len(digest) != 32 {
			errs = append(errs, errors.New("WEBAUTHN_IBOOK_ANDROID_SHA256 must encode a 32-byte certificate fingerprint"))
		} else if strings.EqualFold(ibook, strings.ReplaceAll(c.WebAuthnAndroidSHA256, ":", "")) {
			errs = append(errs, errors.New("the Android certificate fingerprints for OxwaldPass and OxwaldIBook must differ"))
		}
	}
	if err := validateHTTPURL("PULSE_URL", c.PulseURL); err != nil {
		errs = append(errs, err)
	}
	if err := validateHTTPURL("NTFY_URL", c.NtfyURL); err != nil {
		errs = append(errs, err)
	}
	if err := validateHTTPURL("NOTIFY_BOT_URL", c.NotifyBotURL); err != nil {
		errs = append(errs, err)
	}
	if (c.FirebaseProjectID == "") != (c.FirebaseCredentialsFile == "") {
		errs = append(errs, errors.New("FIREBASE_PROJECT_ID and FIREBASE_CREDENTIALS_FILE must be set together"))
	}
	if strings.TrimSpace(c.DatabaseURL) == "" {
		errs = append(errs, errors.New("DATABASE_URL must not be empty"))
	}
	if strings.TrimSpace(c.HDDStorageDir) == "" {
		errs = append(errs, errors.New("HDD_STORAGE_DIR must not be empty"))
	}
	if c.SessionSlidingDays <= 0 {
		errs = append(errs, errors.New("SESSION_SLIDING_DAYS must be > 0"))
	}
	if c.AccessTokenTTLMin <= 0 {
		errs = append(errs, errors.New("ACCESS_TOKEN_TTL_MIN must be > 0"))
	}
	if c.OfflinePassportDays <= 0 {
		errs = append(errs, errors.New("OFFLINE_PASSPORT_DAYS must be > 0"))
	}
	if c.PulseDefaultGlobalMB <= 0 {
		errs = append(errs, errors.New("PULSE_DEFAULT_GLOBAL_MB must be > 0"))
	}
	if c.PulseDefaultAppMB <= 0 {
		errs = append(errs, errors.New("PULSE_DEFAULT_APP_MB must be > 0"))
	}
	if c.PulseDefaultUserMB <= 0 {
		errs = append(errs, errors.New("PULSE_DEFAULT_USER_MB must be > 0"))
	}
	if c.VaultDefaultUserMB <= 0 {
		errs = append(errs, errors.New("VAULT_DEFAULT_USER_MB must be > 0"))
	}

	return errors.Join(errs...)
}

func (c Config) UseRedis() bool {
	return strings.TrimSpace(c.RedisURL) != ""
}

func (c Config) AccessTokenTTL() time.Duration {
	return time.Duration(c.AccessTokenTTLMin) * time.Minute
}

func (c Config) SessionSlidingDuration() time.Duration {
	return time.Duration(c.SessionSlidingDays) * 24 * time.Hour
}

func (c Config) OfflinePassportDuration() time.Duration {
	return time.Duration(c.OfflinePassportDays) * 24 * time.Hour
}

func (c Config) PulseDefaultGlobalBytes() int64 {
	return c.PulseDefaultGlobalMB * 1024 * 1024
}

func (c Config) PulseDefaultAppBytes() int64 {
	return c.PulseDefaultAppMB * 1024 * 1024
}

func (c Config) PulseDefaultUserBytes() int64 {
	return c.PulseDefaultUserMB * 1024 * 1024
}

func (c Config) VaultDefaultUserBytes() int64 {
	return c.VaultDefaultUserMB * 1024 * 1024
}

func parseIntEnv(lookup func(string) (string, bool), key string, fallback int) (int, error) {
	raw, ok := lookup(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	return v, nil
}

func parseInt64Env(lookup func(string) (string, bool), key string, fallback int64) (int64, error) {
	raw, ok := lookup(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	return v, nil
}

func validateHTTPURL(name, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL: %w", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s must use http or https scheme", name)
	}
	if u.Host == "" {
		return fmt.Errorf("%s must include host", name)
	}
	return nil
}
