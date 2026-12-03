package users

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	maxDisplayNameLen = 128
	maxLocaleLen      = 32
	maxAvatarURLLen   = 2048
)

var hexColorRegexp = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// Service implements idv1.UserServiceServer.
type Service struct {
	idv1.UnimplementedUserServiceServer
	store Store
}

// NewService constructs a UserService backed by store.
func NewService(store Store) *Service {
	return &Service{store: store}
}

// GetMyProfile returns the authenticated user's profile and theme preferences.
func (s *Service) GetMyProfile(ctx context.Context, _ *idv1.GetMyProfileRequest) (*idv1.GetMyProfileResponse, error) {
	principal, ok := auth.FromContext(ctx)
	if !ok || strings.TrimSpace(principal.UserID) == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}

	u, err := s.store.GetByID(ctx, principal.UserID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if u.DisabledAt != nil {
		return nil, status.Error(codes.PermissionDenied, ErrDisabled.Error())
	}

	return &idv1.GetMyProfileResponse{
		Profile: userToProto(u),
	}, nil
}

// UpdateMyProfile updates mutable fields on the authenticated user's profile.
func (s *Service) UpdateMyProfile(ctx context.Context, req *idv1.UpdateMyProfileRequest) (*idv1.UpdateMyProfileResponse, error) {
	principal, ok := auth.FromContext(ctx)
	if !ok || strings.TrimSpace(principal.UserID) == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	var in UpdateProfileInput

	if req.DisplayName != nil {
		trimmed := strings.TrimSpace(*req.DisplayName)
		if len(trimmed) > maxDisplayNameLen {
			return nil, status.Errorf(codes.InvalidArgument, "display_name exceeds %d characters", maxDisplayNameLen)
		}
		in.DisplayName = &trimmed
	}

	if req.AvatarUrl != nil {
		trimmed := strings.TrimSpace(*req.AvatarUrl)
		if err := validateAvatarURL(trimmed); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		in.AvatarURL = &trimmed
	}

	if req.Locale != nil {
		trimmed := strings.TrimSpace(*req.Locale)
		if len(trimmed) > maxLocaleLen {
			return nil, status.Errorf(codes.InvalidArgument, "locale exceeds %d characters", maxLocaleLen)
		}
		in.Locale = &trimmed
	}

	if req.Theme != nil {
		accent := strings.TrimSpace(req.Theme.GetAccentHex())
		if accent != "" && !hexColorRegexp.MatchString(accent) {
			return nil, status.Error(codes.InvalidArgument, "theme.accent_hex must be a #RRGGBB hex color")
		}
		in.Theme = &ThemePreferences{
			AccentHex:     strings.ToUpper(accent),
			ThemeMode:     req.Theme.GetThemeMode(),
			HighContrast:  req.Theme.GetHighContrast(),
			ReducedMotion: req.Theme.GetReducedMotion(),
		}
	}

	u, err := s.store.UpdateProfile(ctx, principal.UserID, in)
	if err != nil {
		return nil, mapStoreError(err)
	}

	return &idv1.UpdateMyProfileResponse{
		Profile: userToProto(u),
	}, nil
}

func validateAvatarURL(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > maxAvatarURLLen {
		return errors.New("avatar_url is too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("avatar_url is not a valid URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("avatar_url must use http or https scheme")
	}
	if parsed.Host == "" {
		return errors.New("avatar_url must include a host")
	}
	return nil
}

func mapStoreError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrDisabled):
		return status.Error(codes.PermissionDenied, err.Error())
	default:
		return status.Error(codes.Internal, "internal user store error")
	}
}

func userToProto(u *User) *idv1.UserProfile {
	if u == nil {
		return nil
	}
	profile := &idv1.UserProfile{
		UserId:        u.ID,
		Email:         u.Email,
		EmailVerified: u.EmailVerifiedAt != nil,
		DisplayName:   u.DisplayName,
		AvatarUrl:     u.AvatarURL,
		Locale:        u.Locale,
		Theme: &idv1.UserThemePreferences{
			AccentHex:     u.Theme.AccentHex,
			ThemeMode:     u.Theme.ThemeMode,
			HighContrast:  u.Theme.HighContrast,
			ReducedMotion: u.Theme.ReducedMotion,
		},
	}
	if !u.CreatedAt.IsZero() {
		profile.CreatedAt = timestamppb.New(u.CreatedAt)
	}
	if !u.UpdatedAt.IsZero() {
		profile.UpdatedAt = timestamppb.New(u.UpdatedAt)
	}
	return profile
}
