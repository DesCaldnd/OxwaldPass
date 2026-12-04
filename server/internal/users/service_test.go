package users

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type memStore struct {
	mu    sync.RWMutex
	users map[string]*User
}

func newMemStore(seed ...*User) *memStore {
	m := &memStore{users: make(map[string]*User, len(seed))}
	for _, u := range seed {
		cp := *u
		m.users[u.ID] = &cp
	}
	return m
}

func (m *memStore) GetByID(_ context.Context, userID string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *memStore) UpdateProfile(_ context.Context, userID string, in UpdateProfileInput) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	if u.DisabledAt != nil {
		return nil, ErrDisabled
	}
	if in.DisplayName != nil {
		u.DisplayName = *in.DisplayName
	}
	if in.AvatarURL != nil {
		u.AvatarURL = *in.AvatarURL
	}
	if in.Locale != nil {
		u.Locale = *in.Locale
	}
	if in.Theme != nil {
		u.Theme = *in.Theme
	}
	u.UpdatedAt = time.Now().UTC()
	cp := *u
	return &cp, nil
}

func ctxWithUser(userID string) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{
		UserID:  userID,
		AppID:   "oxwald-hub",
		AppTier: auth.TierEcosystem,
	})
}

func TestGetMyProfile(t *testing.T) {
	verifiedAt := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	createdAt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	disabledAt := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	store := newMemStore(
		&User{
			ID:              "u-1",
			Username:        "alice",
			DisplayName:     "Alice",
			Email:           "alice@oxwald.ru",
			EmailVerifiedAt: &verifiedAt,
			AvatarURL:       "https://oxwald.ru/avatars/alice.png",
			Locale:          "en-US",
			Theme: ThemePreferences{
				AccentHex:     "#3B82F6",
				ThemeMode:     idv1.ThemeMode_THEME_MODE_DARK,
				HighContrast:  true,
				ReducedMotion: false,
			},
			CreatedAt: createdAt,
			UpdatedAt: createdAt,
		},
		&User{
			ID:         "u-disabled",
			Username:   "bob",
			Email:      "bob@oxwald.ru",
			DisabledAt: &disabledAt,
			CreatedAt:  createdAt,
		},
	)
	svc := NewService(store)

	t.Run("unauthenticated", func(t *testing.T) {
		_, err := svc.GetMyProfile(context.Background(), &idv1.GetMyProfileRequest{})
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("expected Unauthenticated, got %v", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		_, err := svc.GetMyProfile(ctxWithUser("u-missing"), &idv1.GetMyProfileRequest{})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("expected NotFound, got %v", err)
		}
	})

	t.Run("disabled account", func(t *testing.T) {
		_, err := svc.GetMyProfile(ctxWithUser("u-disabled"), &idv1.GetMyProfileRequest{})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied, got %v", err)
		}
	})

	t.Run("success", func(t *testing.T) {
		resp, err := svc.GetMyProfile(ctxWithUser("u-1"), &idv1.GetMyProfileRequest{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		p := resp.GetProfile()
		if p.GetUserId() != "u-1" || p.GetEmail() != "alice@oxwald.ru" || !p.GetEmailVerified() {
			t.Fatalf("unexpected profile identity: %+v", p)
		}
		if p.GetDisplayName() != "Alice" || p.GetLocale() != "en-US" {
			t.Fatalf("unexpected profile fields: %+v", p)
		}
		if p.GetTheme().GetAccentHex() != "#3B82F6" || p.GetTheme().GetThemeMode() != idv1.ThemeMode_THEME_MODE_DARK || !p.GetTheme().GetHighContrast() {
			t.Fatalf("unexpected theme: %+v", p.GetTheme())
		}
	})
}

func TestUpdateMyProfile(t *testing.T) {
	createdAt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	store := newMemStore(&User{
		ID:          "u-1",
		Username:    "alice",
		DisplayName: "Alice",
		Email:       "alice@oxwald.ru",
		Locale:      "en-US",
		Theme: ThemePreferences{
			AccentHex: "#112233",
			ThemeMode: idv1.ThemeMode_THEME_MODE_SYSTEM,
		},
		CreatedAt: createdAt,
		UpdatedAt: createdAt,
	})
	svc := NewService(store)

	t.Run("partial update preserves untouched fields", func(t *testing.T) {
		newName := "  Alice Oxwald  "
		resp, err := svc.UpdateMyProfile(ctxWithUser("u-1"), &idv1.UpdateMyProfileRequest{
			DisplayName: &newName,
			Theme: &idv1.UserThemePreferences{
				AccentHex:     "#aa55ff",
				ThemeMode:     idv1.ThemeMode_THEME_MODE_DARK,
				ReducedMotion: true,
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		p := resp.GetProfile()
		if p.GetDisplayName() != "Alice Oxwald" {
			t.Fatalf("expected trimmed display name, got %q", p.GetDisplayName())
		}
		if p.GetLocale() != "en-US" {
			t.Fatalf("expected locale preserved, got %q", p.GetLocale())
		}
		if p.GetTheme().GetAccentHex() != "#AA55FF" || !p.GetTheme().GetReducedMotion() {
			t.Fatalf("unexpected theme: %+v", p.GetTheme())
		}
	})

	t.Run("invalid accent hex rejected", func(t *testing.T) {
		_, err := svc.UpdateMyProfile(ctxWithUser("u-1"), &idv1.UpdateMyProfileRequest{
			Theme: &idv1.UserThemePreferences{AccentHex: "not-a-hex"},
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
	})

	t.Run("invalid avatar url rejected", func(t *testing.T) {
		badURL := "javascript:alert(1)"
		_, err := svc.UpdateMyProfile(ctxWithUser("u-1"), &idv1.UpdateMyProfileRequest{
			AvatarUrl: &badURL,
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
	})

	t.Run("empty avatar url clears avatar", func(t *testing.T) {
		empty := ""
		resp, err := svc.UpdateMyProfile(ctxWithUser("u-1"), &idv1.UpdateMyProfileRequest{
			AvatarUrl: &empty,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.GetProfile().GetAvatarUrl() != "" {
			t.Fatalf("expected empty avatar_url, got %q", resp.GetProfile().GetAvatarUrl())
		}
	})
}
