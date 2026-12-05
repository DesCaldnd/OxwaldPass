package config

import (
	"strings"
	"testing"
	"time"
)

func TestAndroidFingerprintConfiguration(t *testing.T) {
	const key = "WEBAUTHN_ANDROID_SHA256"
	fingerprint := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	got, err := LoadFrom(mapLookup(map[string]string{key: fingerprint}))
	if err != nil || got.WebAuthnAndroidSHA256 != fingerprint {
		t.Fatalf("valid fingerprint rejected: %v", err)
	}
	if _, err := LoadFrom(mapLookup(map[string]string{key: "AA:ZZ"})); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
}

func mapLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func TestLoadFromDefaults(t *testing.T) {
	cfg, err := LoadFrom(mapLookup(nil))
	if err != nil {
		t.Fatalf("LoadFrom(nil) returned error: %v", err)
	}

	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.IssuerURL != DefaultIssuerURL {
		t.Errorf("IssuerURL = %q, want %q", cfg.IssuerURL, DefaultIssuerURL)
	}
	if cfg.PulseURL != DefaultPulseURL {
		t.Errorf("PulseURL = %q, want %q", cfg.PulseURL, DefaultPulseURL)
	}
	if cfg.NtfyURL != DefaultNtfyURL {
		t.Errorf("NtfyURL = %q, want %q", cfg.NtfyURL, DefaultNtfyURL)
	}
	if cfg.NotifyBotURL != DefaultNotifyBotURL {
		t.Errorf("NotifyBotURL = %q, want %q", cfg.NotifyBotURL, DefaultNotifyBotURL)
	}
	if cfg.DatabaseURL != DefaultDatabaseURL {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, DefaultDatabaseURL)
	}
	if cfg.HDDStorageDir != DefaultHDDStorageDir {
		t.Errorf("HDDStorageDir = %q, want %q", cfg.HDDStorageDir, DefaultHDDStorageDir)
	}
	if cfg.UseRedis() {
		t.Errorf("UseRedis() = true, want false when REDIS_URL is empty")
	}
	if cfg.SessionSlidingDuration() != 180*24*time.Hour {
		t.Errorf("SessionSlidingDuration() = %v, want 180d", cfg.SessionSlidingDuration())
	}
	if cfg.AccessTokenTTL() != 15*time.Minute {
		t.Errorf("AccessTokenTTL() = %v, want 15m", cfg.AccessTokenTTL())
	}
	if cfg.OfflinePassportDuration() != 30*24*time.Hour {
		t.Errorf("OfflinePassportDuration() = %v, want 30d", cfg.OfflinePassportDuration())
	}
	if cfg.PulseDefaultGlobalBytes() != 2048*1024*1024 {
		t.Errorf("PulseDefaultGlobalBytes() = %d", cfg.PulseDefaultGlobalBytes())
	}
	if cfg.PulseDefaultAppBytes() != 512*1024*1024 {
		t.Errorf("PulseDefaultAppBytes() = %d", cfg.PulseDefaultAppBytes())
	}
	if cfg.PulseDefaultUserBytes() != 512*1024*1024 {
		t.Errorf("PulseDefaultUserBytes() = %d", cfg.PulseDefaultUserBytes())
	}
	if cfg.VaultDefaultUserBytes() != 500*1024*1024 {
		t.Errorf("VaultDefaultUserBytes() = %d", cfg.VaultDefaultUserBytes())
	}
}

func TestLoadFromOverrides(t *testing.T) {
	env := map[string]string{
		"LISTEN_ADDR":             ":9090",
		"ISSUER_URL":              "https://id.example.com/pass/",
		"PULSE_URL":               "https://id.example.com/pulse/",
		"NTFY_URL":                "https://ntfy.example.com/",
		"NOTIFY_BOT_URL":          "http://127.0.0.1:8081/",
		"DATABASE_URL":            "postgres://u:p@db:5432/oxwald",
		"HDD_STORAGE_DIR":         "/data/oxwald",
		"REDIS_URL":               "redis://redis:6379/0",
		"SIGNING_KEY_SEED":        "deadbeef",
		"SESSION_SLIDING_DAYS":    "90",
		"ACCESS_TOKEN_TTL_MIN":    "10",
		"OFFLINE_PASSPORT_DAYS":   "14",
		"PULSE_DEFAULT_GLOBAL_MB": "4096",
		"PULSE_DEFAULT_APP_MB":    "256",
		"PULSE_DEFAULT_USER_MB":   "128",
		"VAULT_DEFAULT_USER_MB":   "1024",
	}

	cfg, err := LoadFrom(mapLookup(env))
	if err != nil {
		t.Fatalf("LoadFrom(env) returned error: %v", err)
	}

	if cfg.ListenAddr != ":9090" {
		t.Errorf("ListenAddr = %q, want :9090", cfg.ListenAddr)
	}
	if cfg.IssuerURL != "https://id.example.com/pass" {
		t.Errorf("IssuerURL trailing slash not trimmed: %q", cfg.IssuerURL)
	}
	if cfg.PulseURL != "https://id.example.com/pulse" {
		t.Errorf("PulseURL trailing slash not trimmed: %q", cfg.PulseURL)
	}
	if !cfg.UseRedis() || cfg.RedisURL != "redis://redis:6379/0" {
		t.Errorf("RedisURL = %q, UseRedis() = %v", cfg.RedisURL, cfg.UseRedis())
	}
	if cfg.SigningKeySeed != "deadbeef" {
		t.Errorf("SigningKeySeed = %q, want deadbeef", cfg.SigningKeySeed)
	}
	if cfg.SessionSlidingDays != 90 || cfg.AccessTokenTTLMin != 10 || cfg.OfflinePassportDays != 14 {
		t.Errorf("TTL overrides not applied: %+v", cfg)
	}
	if cfg.PulseDefaultGlobalMB != 4096 || cfg.PulseDefaultAppMB != 256 || cfg.PulseDefaultUserMB != 128 || cfg.VaultDefaultUserMB != 1024 {
		t.Errorf("Quota overrides not applied: %+v", cfg)
	}
}

func TestLoadFromValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{name: "empty listen addr", env: map[string]string{"LISTEN_ADDR": ""}},
		{name: "invalid issuer url", env: map[string]string{"ISSUER_URL": "ftp://oxwald.ru"}},
		{name: "missing host in pulse url", env: map[string]string{"PULSE_URL": "https://"}},
		{name: "empty database url", env: map[string]string{"DATABASE_URL": ""}},
		{name: "empty hdd dir", env: map[string]string{"HDD_STORAGE_DIR": ""}},
		{name: "non-numeric sliding days", env: map[string]string{"SESSION_SLIDING_DAYS": "abc"}},
		{name: "zero access token ttl", env: map[string]string{"ACCESS_TOKEN_TTL_MIN": "0"}},
		{name: "negative offline passport days", env: map[string]string{"OFFLINE_PASSPORT_DAYS": "-1"}},
		{name: "zero global pulse quota", env: map[string]string{"PULSE_DEFAULT_GLOBAL_MB": "0"}},
		{name: "negative vault quota", env: map[string]string{"VAULT_DEFAULT_USER_MB": "-5"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadFrom(mapLookup(tc.env)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestFirebaseConfigurationIsOptionalAndPaired(t *testing.T) {
	config, err := LoadFrom(func(string) (string, bool) { return "", false })
	if err != nil || config.FirebaseProjectID != "" || config.FirebaseCredentialsFile != "" {
		t.Fatalf("unexpected default Firebase configuration: %v", err)
	}
	values := map[string]string{"FIREBASE_PROJECT_ID": " test-firebase-project "}
	lookup := func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
	if _, err := LoadFrom(lookup); err == nil {
		t.Fatal("accepted incomplete Firebase configuration")
	}
	values["FIREBASE_CREDENTIALS_FILE"] = "/etc/firebase/service-account.json"
	config, err = LoadFrom(lookup)
	if err != nil || config.FirebaseProjectID != "test-firebase-project" || config.FirebaseCredentialsFile != values["FIREBASE_CREDENTIALS_FILE"] {
		t.Fatalf("could not load paired Firebase configuration: %v", err)
	}
}
