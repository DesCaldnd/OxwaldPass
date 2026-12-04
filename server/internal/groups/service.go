package groups

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	maxGroupNameLen   = 128
	defaultInviteTTL  = 7 * 24 * time.Hour
	shortCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// MembershipEvent describes a membership removal or departure for downstream revocation hooks.
type MembershipEvent struct {
	GroupType idv1.GroupType
	GroupID   string
	UserID    string
	ActorID   string
	Reason    string
	At        time.Time
}

// OnMemberRemovedFunc is invoked after a member is removed from or leaves a group.
type OnMemberRemovedFunc func(ctx context.Context, event MembershipEvent)

// Option configures a Groups Service.
type Option func(*Service)

// WithIssuerURL sets the base issuer URL used when formatting invite links.
func WithIssuerURL(issuerURL string) Option {
	return func(s *Service) {
		s.issuerURL = strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	}
}

// WithOnMemberRemoved registers a callback fired whenever a member is removed or leaves a group.
func WithOnMemberRemoved(fn OnMemberRemovedFunc) Option {
	return func(s *Service) {
		s.onMemberRemoved = fn
	}
}

// WithClock overrides the clock used for invite expiration and timestamps (primarily for testing).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// Service implements idv1.GroupsServiceServer.
type Service struct {
	idv1.UnimplementedGroupsServiceServer
	store           Store
	issuerURL       string
	onMemberRemoved OnMemberRemovedFunc
	now             func() time.Time
}

// NewService constructs a GroupsService backed by store.
func NewService(store Store, opts ...Option) *Service {
	s := &Service{
		store:     store,
		issuerURL: "https://oxwald.ru/pass",
		now:       func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func requirePrincipal(ctx context.Context) (*auth.AuthPrincipal, error) {
	p, ok := auth.FromContext(ctx)
	if !ok || strings.TrimSpace(p.UserID) == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	return p, nil
}

// GetMyGroups returns the authenticated user's single Family (if any) and all Teams.
func (s *Service) GetMyGroups(ctx context.Context, _ *idv1.GetMyGroupsRequest) (*idv1.GetMyGroupsResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}

	fam, err := s.store.GetUserFamily(ctx, p.UserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	teams, err := s.store.ListUserTeams(ctx, p.UserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	protoTeams := make([]*idv1.Team, 0, len(teams))
	for _, t := range teams {
		protoTeams = append(protoTeams, teamToProto(t))
	}

	return &idv1.GetMyGroupsResponse{
		Family: familyToProto(fam),
		Teams:  protoTeams,
	}, nil
}

// CreateFamily creates a new Family with the caller as OWNER.
// Strictly enforces that a user may belong to at most 1 Family.
func (s *Service) CreateFamily(ctx context.Context, req *idv1.CreateFamilyRequest) (*idv1.CreateFamilyResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	name := strings.TrimSpace(req.GetName())
	if name == "" || len(name) > maxGroupNameLen {
		return nil, status.Errorf(codes.InvalidArgument, "family name must be 1..%d characters", maxGroupNameLen)
	}

	existing, err := s.store.GetUserFamily(ctx, p.UserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if existing != nil {
		return nil, status.Error(codes.FailedPrecondition, ErrAlreadyInFamily.Error())
	}

	fam, err := s.store.CreateFamily(ctx, p.UserID, name)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.CreateFamilyResponse{
		Family: familyToProto(fam),
	}, nil
}

// CreateTeam creates a new Team with the caller as OWNER.
// A user may belong to 0..N Teams simultaneously.
func (s *Service) CreateTeam(ctx context.Context, req *idv1.CreateTeamRequest) (*idv1.CreateTeamResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	name := strings.TrimSpace(req.GetName())
	if name == "" || len(name) > maxGroupNameLen {
		return nil, status.Errorf(codes.InvalidArgument, "team name must be 1..%d characters", maxGroupNameLen)
	}

	perms := make([]AppPermission, 0, len(req.GetAppPermissions()))
	for _, ap := range req.GetAppPermissions() {
		appID := strings.TrimSpace(ap.GetAppId())
		if appID == "" {
			return nil, status.Error(codes.InvalidArgument, "app_permissions.app_id must not be empty")
		}
		scopes := make([]string, len(ap.GetScopes()))
		copy(scopes, ap.GetScopes())
		perms = append(perms, AppPermission{AppID: appID, Scopes: scopes})
	}

	team, err := s.store.CreateTeam(ctx, p.UserID, name, perms)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.CreateTeamResponse{
		Team: teamToProto(team),
	}, nil
}

// CreateInvite creates an invite link, QR payload, and short code for a Family or Team.
// Requires OWNER or ADMIN role in the target group.
func (s *Service) CreateInvite(ctx context.Context, req *idv1.CreateInviteRequest) (*idv1.CreateInviteResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	gt := req.GetGroupType()
	groupID := strings.TrimSpace(req.GetGroupId())
	if err := validateGroupRef(gt, groupID); err != nil {
		return nil, err
	}

	caller, err := s.store.GetMember(ctx, gt, groupID, p.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Error(codes.PermissionDenied, "caller is not a member of the group")
		}
		return nil, mapStoreErr(err)
	}
	if caller.Role != idv1.GroupRole_GROUP_ROLE_OWNER && caller.Role != idv1.GroupRole_GROUP_ROLE_ADMIN {
		return nil, status.Error(codes.PermissionDenied, "only OWNER or ADMIN may create invites")
	}

	targetRole := req.GetRole()
	if targetRole == idv1.GroupRole_GROUP_ROLE_UNSPECIFIED {
		targetRole = idv1.GroupRole_GROUP_ROLE_MEMBER
	}
	if err := validateAssignableRole(gt, targetRole); err != nil {
		return nil, err
	}
	if targetRole == idv1.GroupRole_GROUP_ROLE_ADMIN && caller.Role != idv1.GroupRole_GROUP_ROLE_OWNER {
		return nil, status.Error(codes.PermissionDenied, "only OWNER may invite ADMIN members")
	}

	now := s.now()
	expiresAt := now.Add(defaultInviteTTL)
	if req.GetExpiresAt() != nil {
		expiresAt = req.GetExpiresAt().AsTime().UTC()
		if !expiresAt.After(now) {
			return nil, status.Error(codes.InvalidArgument, "expires_at must be in the future")
		}
	}

	maxUses := req.GetMaxUses()
	if maxUses == 0 {
		maxUses = 1
	}

	code, err := generateShortCode()
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to generate invite code")
	}
	token, err := generateToken()
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to generate invite token")
	}

	inv, err := s.store.CreateInvite(ctx, Invite{
		ID:        uuid.NewString(),
		Code:      code,
		Token:     token,
		CreatedBy: p.UserID,
		GroupType: gt,
		GroupID:   groupID,
		Role:      targetRole,
		MaxUses:   maxUses,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	})
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.CreateInviteResponse{
		Invite: &idv1.GroupInvite{
			InviteId:   inv.ID,
			GroupType:  inv.GroupType,
			GroupId:    inv.GroupID,
			Role:       inv.Role,
			InviteLink: fmt.Sprintf("%s/invite/%s", s.issuerURL, inv.Token),
			QrPayload:  fmt.Sprintf("oxwald://invite?token=%s", inv.Token),
			ShortCode:  inv.Code,
			ExpiresAt:  timestamppb.New(inv.ExpiresAt),
			MaxUses:    inv.MaxUses,
		},
	}, nil
}

// AcceptInvite redeems a group invite by short code or token.
// Enforces the max-1 Family invariant when accepting a Family invite.
func (s *Service) AcceptInvite(ctx context.Context, req *idv1.AcceptInviteRequest) (*idv1.AcceptInviteResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || strings.TrimSpace(req.GetCodeOrToken()) == "" {
		return nil, status.Error(codes.InvalidArgument, "code_or_token is required")
	}

	inv, err := s.store.AcceptInvite(ctx, strings.TrimSpace(req.GetCodeOrToken()), p.UserID, s.now())
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.AcceptInviteResponse{
		GroupType:    inv.GroupType,
		GroupId:      inv.GroupID,
		AssignedRole: inv.Role,
	}, nil
}

// UpdateMemberRole updates a member's role (and optional guest expiration for Teams).
func (s *Service) UpdateMemberRole(ctx context.Context, req *idv1.UpdateMemberRoleRequest) (*idv1.UpdateMemberRoleResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	gt := req.GetGroupType()
	groupID := strings.TrimSpace(req.GetGroupId())
	targetUserID := strings.TrimSpace(req.GetUserId())
	if err := validateGroupRef(gt, groupID); err != nil {
		return nil, err
	}
	if targetUserID == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id is required")
	}
	if err := validateAssignableRole(gt, req.GetRole()); err != nil {
		return nil, err
	}

	caller, err := s.store.GetMember(ctx, gt, groupID, p.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Error(codes.PermissionDenied, "caller is not a member of the group")
		}
		return nil, mapStoreErr(err)
	}
	if caller.Role != idv1.GroupRole_GROUP_ROLE_OWNER && caller.Role != idv1.GroupRole_GROUP_ROLE_ADMIN {
		return nil, status.Error(codes.PermissionDenied, "only OWNER or ADMIN may update member roles")
	}

	target, err := s.store.GetMember(ctx, gt, groupID, targetUserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if target.Role == idv1.GroupRole_GROUP_ROLE_OWNER {
		return nil, status.Error(codes.FailedPrecondition, "cannot change role of group OWNER")
	}
	if caller.Role == idv1.GroupRole_GROUP_ROLE_ADMIN {
		if target.Role == idv1.GroupRole_GROUP_ROLE_ADMIN || req.GetRole() == idv1.GroupRole_GROUP_ROLE_ADMIN {
			return nil, status.Error(codes.PermissionDenied, "ADMIN cannot modify or promote ADMIN members")
		}
	}

	var expiresAt *time.Time
	if req.GetExpiresAt() != nil {
		t := req.GetExpiresAt().AsTime().UTC()
		expiresAt = &t
	}

	updated, err := s.store.UpdateMemberRole(ctx, gt, groupID, targetUserID, req.GetRole(), expiresAt)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.UpdateMemberRoleResponse{
		Member: memberToProto(*updated),
	}, nil
}

// RemoveMember removes a member from a Family or Team and emits the revocation callback.
func (s *Service) RemoveMember(ctx context.Context, req *idv1.RemoveMemberRequest) (*idv1.RemoveMemberResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	gt := req.GetGroupType()
	groupID := strings.TrimSpace(req.GetGroupId())
	targetUserID := strings.TrimSpace(req.GetUserId())
	if err := validateGroupRef(gt, groupID); err != nil {
		return nil, err
	}
	if targetUserID == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id is required")
	}

	caller, err := s.store.GetMember(ctx, gt, groupID, p.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Error(codes.PermissionDenied, "caller is not a member of the group")
		}
		return nil, mapStoreErr(err)
	}
	if caller.Role != idv1.GroupRole_GROUP_ROLE_OWNER && caller.Role != idv1.GroupRole_GROUP_ROLE_ADMIN {
		return nil, status.Error(codes.PermissionDenied, "only OWNER or ADMIN may remove members")
	}

	target, err := s.store.GetMember(ctx, gt, groupID, targetUserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if target.Role == idv1.GroupRole_GROUP_ROLE_OWNER {
		return nil, status.Error(codes.FailedPrecondition, "cannot remove group OWNER")
	}
	if caller.Role == idv1.GroupRole_GROUP_ROLE_ADMIN && target.Role == idv1.GroupRole_GROUP_ROLE_ADMIN {
		return nil, status.Error(codes.PermissionDenied, "ADMIN cannot remove another ADMIN")
	}

	if err := s.store.RemoveMember(ctx, gt, groupID, targetUserID, false); err != nil {
		return nil, mapStoreErr(err)
	}

	if s.onMemberRemoved != nil {
		s.onMemberRemoved(ctx, MembershipEvent{
			GroupType: gt,
			GroupID:   groupID,
			UserID:    targetUserID,
			ActorID:   p.UserID,
			Reason:    "removed",
			At:        s.now(),
		})
	}

	return &idv1.RemoveMemberResponse{Removed: true}, nil
}

// LeaveGroup removes the authenticated user from a Family or Team.
func (s *Service) LeaveGroup(ctx context.Context, req *idv1.LeaveGroupRequest) (*idv1.LeaveGroupResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	gt := req.GetGroupType()
	groupID := strings.TrimSpace(req.GetGroupId())
	if err := validateGroupRef(gt, groupID); err != nil {
		return nil, err
	}

	member, err := s.store.GetMember(ctx, gt, groupID, p.UserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	if member.Role == idv1.GroupRole_GROUP_ROLE_OWNER {
		count, err := s.store.CountMembers(ctx, gt, groupID)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if count > 1 {
			return nil, status.Error(codes.FailedPrecondition, ErrOwnerCannotLeave.Error())
		}
	}

	if err := s.store.RemoveMember(ctx, gt, groupID, p.UserID, true); err != nil {
		return nil, mapStoreErr(err)
	}

	if s.onMemberRemoved != nil {
		s.onMemberRemoved(ctx, MembershipEvent{
			GroupType: gt,
			GroupID:   groupID,
			UserID:    p.UserID,
			ActorID:   p.UserID,
			Reason:    "left",
			At:        s.now(),
		})
	}

	return &idv1.LeaveGroupResponse{Left: true}, nil
}

func validateGroupRef(gt idv1.GroupType, groupID string) error {
	if gt != idv1.GroupType_GROUP_TYPE_FAMILY && gt != idv1.GroupType_GROUP_TYPE_TEAM {
		return status.Error(codes.InvalidArgument, "group_type must be FAMILY or TEAM")
	}
	if groupID == "" {
		return status.Error(codes.InvalidArgument, "group_id is required")
	}
	return nil
}

func validateAssignableRole(gt idv1.GroupType, role idv1.GroupRole) error {
	switch role {
	case idv1.GroupRole_GROUP_ROLE_ADMIN, idv1.GroupRole_GROUP_ROLE_MEMBER:
		return nil
	case idv1.GroupRole_GROUP_ROLE_GUEST:
		if gt == idv1.GroupType_GROUP_TYPE_FAMILY {
			return status.Error(codes.InvalidArgument, "GUEST role is not supported for Family groups")
		}
		return nil
	default:
		return status.Error(codes.InvalidArgument, "invalid assignable group role")
	}
}

func mapStoreErr(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrAlreadyInFamily),
		errors.Is(err, ErrInviteExpired),
		errors.Is(err, ErrInviteRevoked),
		errors.Is(err, ErrInviteExhausted),
		errors.Is(err, ErrOwnerCannotLeave):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrAlreadyMember):
		return status.Error(codes.AlreadyExists, err.Error())
	default:
		return status.Error(codes.Internal, "internal groups store error")
	}
}

func generateShortCode() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, 9)
	for i := 0; i < 4; i++ {
		out[i] = shortCodeAlphabet[int(buf[i])%len(shortCodeAlphabet)]
	}
	out[4] = '-'
	for i := 4; i < 8; i++ {
		out[i+1] = shortCodeAlphabet[int(buf[i])%len(shortCodeAlphabet)]
	}
	return string(out), nil
}

func generateToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func familyToProto(f *Family) *idv1.Family {
	if f == nil {
		return nil
	}
	members := make([]*idv1.GroupMember, 0, len(f.Members))
	for _, m := range f.Members {
		members = append(members, memberToProto(m))
	}
	out := &idv1.Family{
		Id:      f.ID,
		Name:    f.Name,
		OwnerId: f.OwnerID,
		Members: members,
	}
	if !f.CreatedAt.IsZero() {
		out.CreatedAt = timestamppb.New(f.CreatedAt)
	}
	return out
}

func teamToProto(t *Team) *idv1.Team {
	if t == nil {
		return nil
	}
	members := make([]*idv1.GroupMember, 0, len(t.Members))
	for _, m := range t.Members {
		members = append(members, memberToProto(m))
	}
	perms := make([]*idv1.AppPermission, 0, len(t.AppPermissions))
	for _, p := range t.AppPermissions {
		scopes := make([]string, len(p.Scopes))
		copy(scopes, p.Scopes)
		perms = append(perms, &idv1.AppPermission{
			AppId:  p.AppID,
			Scopes: scopes,
		})
	}
	out := &idv1.Team{
		Id:             t.ID,
		Name:           t.Name,
		OwnerId:        t.OwnerID,
		Members:        members,
		AppPermissions: perms,
	}
	if !t.CreatedAt.IsZero() {
		out.CreatedAt = timestamppb.New(t.CreatedAt)
	}
	return out
}

func memberToProto(m Member) *idv1.GroupMember {
	out := &idv1.GroupMember{
		UserId:      m.UserID,
		DisplayName: m.DisplayName,
		AvatarUrl:   m.AvatarURL,
		Role:        m.Role,
	}
	if !m.JoinedAt.IsZero() {
		out.JoinedAt = timestamppb.New(m.JoinedAt)
	}
	if m.ExpiresAt != nil {
		out.ExpiresAt = timestamppb.New(*m.ExpiresAt)
	}
	return out
}
