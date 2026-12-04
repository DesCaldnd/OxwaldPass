package main

import (
	"testing"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/users"
	"github.com/google/uuid"
)

func TestProfileThemePostgres(t *testing.T) {
	pool := openTestPostgres(t, "profile_test_")
	userID := uuid.NewString()
	ctx := auth.WithPrincipal(t.Context(), &auth.AuthPrincipal{UserID: userID})
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, username, email, theme_mode, accent_override_hex)
		VALUES ($1, 'fixture', 'fixture@example.invalid', 'UNIFIED_ACCENT', '#112233')
	`, userID); err != nil {
		t.Fatal(err)
	}

	checkStoredTheme := func(want idv1.ThemeMode, accent string) {
		t.Helper()
		// Read through a fresh service, like the client does after restarting.
		svc := users.NewService(users.NewPGStore(pool))
		resp, err := svc.GetMyProfile(ctx, &idv1.GetMyProfileRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if theme := resp.GetProfile().GetTheme(); theme.GetThemeMode() != want || theme.GetAccentHex() != accent {
			t.Fatalf("stored theme = %v, want %s and %s", theme, want, accent)
		}
		wantPolicy := "PER_APP"
		if accent != "" {
			wantPolicy = "UNIFIED_ACCENT"
		}
		var policy string
		if err := pool.QueryRow(ctx, "SELECT theme_mode FROM users WHERE id = $1", userID).Scan(&policy); err != nil {
			t.Fatal(err)
		}
		if policy != wantPolicy {
			t.Fatalf("accent policy = %s, want %s", policy, wantPolicy)
		}
	}
	checkStoredTheme(idv1.ThemeMode_THEME_MODE_SYSTEM, "#112233")

	svc := users.NewService(users.NewPGStore(pool))
	save := func(req *idv1.UpdateMyProfileRequest, want idv1.ThemeMode, accent string) {
		t.Helper()
		resp, err := svc.UpdateMyProfile(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if mode := resp.GetProfile().GetTheme().GetThemeMode(); mode != want {
			t.Fatalf("updated theme = %s, want %s", mode, want)
		}
		checkStoredTheme(want, accent)
	}

	save(&idv1.UpdateMyProfileRequest{Theme: &idv1.UserThemePreferences{
		ThemeMode: idv1.ThemeMode_THEME_MODE_LIGHT, AccentHex: "#112233",
	}}, idv1.ThemeMode_THEME_MODE_LIGHT, "#112233")

	displayName := "Updated name"
	save(&idv1.UpdateMyProfileRequest{DisplayName: &displayName}, idv1.ThemeMode_THEME_MODE_LIGHT, "#112233")
	save(&idv1.UpdateMyProfileRequest{Theme: &idv1.UserThemePreferences{
		AccentHex: "#445566",
	}}, idv1.ThemeMode_THEME_MODE_LIGHT, "#445566")

	for _, mode := range []idv1.ThemeMode{idv1.ThemeMode_THEME_MODE_DARK, idv1.ThemeMode_THEME_MODE_SYSTEM} {
		save(&idv1.UpdateMyProfileRequest{Theme: &idv1.UserThemePreferences{ThemeMode: mode}}, mode, "")
	}
}
