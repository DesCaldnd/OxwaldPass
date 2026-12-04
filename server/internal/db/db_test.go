package db

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestLoadMigrationsEmbedded(t *testing.T) {
	migrations, err := LoadMigrations()
	if err != nil {
		t.Fatalf("LoadMigrations() error: %v", err)
	}
	if len(migrations) == 0 {
		t.Fatal("expected at least 1 embedded migration")
	}
	if migrations[0].Version != "001_init" {
		t.Errorf("first migration version = %q, want %q", migrations[0].Version, "001_init")
	}
	if strings.TrimSpace(migrations[0].SQL) == "" {
		t.Fatal("001_init SQL must not be empty")
	}
}

func TestSchemaInvariantsInInitMigration(t *testing.T) {
	migrations, err := LoadMigrations()
	if err != nil {
		t.Fatalf("LoadMigrations() error: %v", err)
	}
	sql := migrations[0].SQL

	requiredTables := []string{
		// 22 core tables from TZ-OXWALD-ID.md §2
		"users",
		"user_totp",
		"webauthn_credentials",
		"registration_settings",
		"invites",
		"access_requests",
		"families",
		"family_members",
		"teams",
		"team_members",
		"team_app_permissions",
		"devices",
		"sessions",
		"apps",
		"app_releases",
		"pulse_events",
		"pulse_daily_agg",
		"pulse_quotas",
		"vault_blobs",
		"notifications",
		"activity_cards",
		"automation_rules",
		// 4 stateful OIDC/QR/Device tables
		"signing_keys",
		"oauth_codes",
		"device_codes",
		"qr_login_challenges",
	}

	for _, table := range requiredTables {
		pattern := regexp.MustCompile(`(?i)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+` + regexp.QuoteMeta(table) + `\b`)
		if !pattern.MatchString(sql) {
			t.Errorf("missing CREATE TABLE for %q in 001_init.sql", table)
		}
	}

	// Verify hard DB invariant: family_members has user_id UUID PRIMARY KEY (max 1 family per user)
	familyInvariant := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+family_members\s*\([^;]*user_id\s+UUID\s+PRIMARY\s+KEY`)
	if !familyInvariant.MatchString(sql) {
		t.Error("family_members must enforce user_id UUID PRIMARY KEY (max 1 family per user)")
	}

	// Verify users.email is NOT NULL UNIQUE CITEXT
	emailInvariant := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+users\s*\([^;]*email\s+CITEXT\s+NOT\s+NULL\s+UNIQUE`)
	if !emailInvariant.MatchString(sql) {
		t.Error("users.email must be CITEXT NOT NULL UNIQUE")
	}

	// Verify registration_settings singleton constraint
	singletonInvariant := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+registration_settings\s*\([^;]*CHECK\s*\(\s*id\s*=\s*1\s*\)`)
	if !singletonInvariant.MatchString(sql) {
		t.Error("registration_settings must enforce singleton CHECK (id = 1)")
	}

	// Verify PKCE S256 constraint in oauth_codes
	pkceInvariant := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+oauth_codes\s*\([^;]*code_challenge_method\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'S256'\s+CHECK\s*\(\s*code_challenge_method\s*=\s*'S256'\s*\)`)
	if !pkceInvariant.MatchString(sql) {
		t.Error("oauth_codes must enforce code_challenge_method = 'S256'")
	}

	// Verify pulse_events payload_bytes <= 4096 check
	pulseSizeInvariant := regexp.MustCompile(`(?is)payload_bytes\s+INT\s+NOT\s+NULL\s+CHECK\s*\(\s*payload_bytes\s*>=\s*0\s+AND\s+payload_bytes\s*<=\s*4096\s*\)`)
	if !pulseSizeInvariant.MatchString(sql) {
		t.Error("pulse_events must enforce payload_bytes <= 4096")
	}
}

func TestNewUUIDv7FormatAndMonotonicity(t *testing.T) {
	const count = 256
	prev := NewUUIDv7()
	if prev.Version() != 7 {
		t.Fatalf("UUID version = %d, want 7", prev.Version())
	}
	if prev.Variant() != uuid.RFC4122 {
		t.Fatalf("UUID variant = %v, want RFC4122", prev.Variant())
	}

	seen := make(map[uuid.UUID]struct{}, count)
	seen[prev] = struct{}{}

	for i := 1; i < count; i++ {
		cur := NewUUIDv7()
		if cur.Version() != 7 {
			t.Fatalf("iter %d: UUID version = %d, want 7", i, cur.Version())
		}
		if cur.Variant() != uuid.RFC4122 {
			t.Fatalf("iter %d: UUID variant = %v, want RFC4122", i, cur.Variant())
		}
		if _, dup := seen[cur]; dup {
			t.Fatalf("iter %d: duplicate UUIDv7 generated: %s", i, cur)
		}
		seen[cur] = struct{}{}

		// UUIDv7 bytes must be strictly non-decreasing (monotonic).
		if bytes.Compare(prev[:], cur[:]) >= 0 {
			t.Fatalf("iter %d: UUIDv7 not strictly monotonic: prev=%s cur=%s", i, prev, cur)
		}
		prev = cur
	}
}

func TestConnectAndMigrateValidation(t *testing.T) {
	if _, err := Connect(context.Background(), ""); err == nil {
		t.Error("Connect with empty URL should return error")
	}
	if err := Migrate(context.Background(), nil); err == nil {
		t.Error("Migrate with nil pool should return error")
	}
}
