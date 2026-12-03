package groups

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memGroupStore struct {
	mu            sync.RWMutex
	families      map[string]*Family
	userFamily    map[string]string // userID -> familyID (enforces max 1 family)
	familyMembers map[string]map[string]Member
	teams         map[string]*Team
	teamMembers   map[string]map[string]Member
	invites       map[string]*Invite
}

func newMemGroupStore() *memGroupStore {
	return &memGroupStore{
		families:      make(map[string]*Family),
		userFamily:    make(map[string]string),
		familyMembers: make(map[string]map[string]Member),
		teams:         make(map[string]*Team),
		teamMembers:   make(map[string]map[string]Member),
		invites:       make(map[string]*Invite),
	}
}

func (m *memGroupStore) GetUserFamily(_ context.Context, userID string) (*Family, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	famID, ok := m.userFamily[userID]
	if !ok {
		return nil, nil
	}
	f := *m.families[famID]
	for _, mem := range m.familyMembers[famID] {
		f.Members = append(f.Members, mem)
	}
	return &f, nil
}

func (m *memGroupStore) ListUserTeams(_ context.Context, userID string) ([]*Team, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Team
	for teamID, members := range m.teamMembers {
		if _, ok := members[userID]; !ok {
			continue
		}
		t := *m.teams[teamID]
		t.Members = nil
		for _, mem := range members {
			t.Members = append(t.Members, mem)
		}
		out = append(out, &t)
	}
	return out, nil
}

func (m *memGroupStore) CreateFamily(_ context.Context, ownerID, name string) (*Family, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.userFamily[ownerID]; exists {
		return nil, ErrAlreadyInFamily
	}
	now := time.Now().UTC()
	id := uuid.NewString()
	fam := &Family{ID: id, Name: name, OwnerID: ownerID, CreatedAt: now}
	ownerMem := Member{UserID: ownerID, DisplayName: ownerID, Role: idv1.GroupRole_GROUP_ROLE_OWNER, JoinedAt: now}
	m.families[id] = fam
	m.userFamily[ownerID] = id
	m.familyMembers[id] = map[string]Member{ownerID: ownerMem}

	cp := *fam
	cp.Members = []Member{ownerMem}
	return &cp, nil
}

func (m *memGroupStore) CreateTeam(_ context.Context, ownerID, name string, perms []AppPermission) (*Team, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	id := uuid.NewString()
	team := &Team{ID: id, Name: name, OwnerID: ownerID, AppPermissions: perms, CreatedAt: now}
	ownerMem := Member{UserID: ownerID, DisplayName: ownerID, Role: idv1.GroupRole_GROUP_ROLE_OWNER, JoinedAt: now}
	m.teams[id] = team
	m.teamMembers[id] = map[string]Member{ownerID: ownerMem}

	cp := *team
	cp.Members = []Member{ownerMem}
	return &cp, nil
}

func (m *memGroupStore) GetMember(_ context.Context, groupType idv1.GroupType, groupID, userID string) (*Member, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var members map[string]Member
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		members = m.familyMembers[groupID]
	case idv1.GroupType_GROUP_TYPE_TEAM:
		members = m.teamMembers[groupID]
	}
	mem, ok := members[userID]
	if !ok {
		return nil, ErrNotFound
	}
	return &mem, nil
}

func (m *memGroupStore) CountMembers(_ context.Context, groupType idv1.GroupType, groupID string) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		return len(m.familyMembers[groupID]), nil
	case idv1.GroupType_GROUP_TYPE_TEAM:
		return len(m.teamMembers[groupID]), nil
	default:
		return 0, ErrNotFound
	}
}

func (m *memGroupStore) UpdateMemberRole(_ context.Context, groupType idv1.GroupType, groupID, userID string, role idv1.GroupRole, expiresAt *time.Time) (*Member, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var members map[string]Member
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		members = m.familyMembers[groupID]
	case idv1.GroupType_GROUP_TYPE_TEAM:
		members = m.teamMembers[groupID]
	}
	mem, ok := members[userID]
	if !ok {
		return nil, ErrNotFound
	}
	mem.Role = role
	mem.ExpiresAt = expiresAt
	members[userID] = mem
	return &mem, nil
}

func (m *memGroupStore) RemoveMember(_ context.Context, groupType idv1.GroupType, groupID, userID string, deleteGroupIfEmpty bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		members := m.familyMembers[groupID]
		if _, ok := members[userID]; !ok {
			return ErrNotFound
		}
		delete(members, userID)
		delete(m.userFamily, userID)
		if deleteGroupIfEmpty && len(members) == 0 {
			delete(m.familyMembers, groupID)
			delete(m.families, groupID)
		}
		return nil

	case idv1.GroupType_GROUP_TYPE_TEAM:
		members := m.teamMembers[groupID]
		if _, ok := members[userID]; !ok {
			return ErrNotFound
		}
		delete(members, userID)
		if deleteGroupIfEmpty && len(members) == 0 {
			delete(m.teamMembers, groupID)
			delete(m.teams, groupID)
		}
		return nil
	default:
		return ErrNotFound
	}
}

func (m *memGroupStore) CreateInvite(_ context.Context, inv Invite) (*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := inv
	m.invites[inv.ID] = &cp
	return &cp, nil
}

func (m *memGroupStore) AcceptInvite(_ context.Context, codeOrToken, userID string, now time.Time) (*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found *Invite
	for _, inv := range m.invites {
		if inv.Code == codeOrToken || inv.Token == codeOrToken {
			found = inv
			break
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}
	if found.RevokedAt != nil {
		return nil, ErrInviteRevoked
	}
	if !now.Before(found.ExpiresAt) {
		return nil, ErrInviteExpired
	}
	if found.UsedCount >= found.MaxUses {
		return nil, ErrInviteExhausted
	}

	switch found.GroupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		if _, exists := m.userFamily[userID]; exists {
			return nil, ErrAlreadyInFamily
		}
		m.userFamily[userID] = found.GroupID
		m.familyMembers[found.GroupID][userID] = Member{
			UserID:      userID,
			DisplayName: userID,
			Role:        found.Role,
			JoinedAt:    now,
		}
	case idv1.GroupType_GROUP_TYPE_TEAM:
		if _, exists := m.teamMembers[found.GroupID][userID]; exists {
			return nil, ErrAlreadyMember
		}
		m.teamMembers[found.GroupID][userID] = Member{
			UserID:      userID,
			DisplayName: userID,
			Role:        found.Role,
			JoinedAt:    now,
		}
	}

	found.UsedCount++
	cp := *found
	return &cp, nil
}

func ctxUser(userID string) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{
		UserID:  userID,
		AppID:   "oxwald-hub",
		AppTier: auth.TierEcosystem,
	})
}

func TestFamilyMaxOneAndMultipleTeamsInvariant(t *testing.T) {
	store := newMemGroupStore()
	svc := NewService(store)

	// Alice creates Family #1 -> OK.
	fam1, err := svc.CreateFamily(ctxUser("alice"), &idv1.CreateFamilyRequest{Name: "Oxwald Family"})
	if err != nil {
		t.Fatalf("CreateFamily #1 failed: %v", err)
	}
	if fam1.GetFamily().GetName() != "Oxwald Family" {
		t.Fatalf("unexpected family name: %q", fam1.GetFamily().GetName())
	}

	// Alice attempts to create Family #2 -> FailedPrecondition.
	_, err = svc.CreateFamily(ctxUser("alice"), &idv1.CreateFamilyRequest{Name: "Second Family"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition for second family, got %v", err)
	}

	// Bob creates Family #2 and invites Alice -> Alice cannot accept because she already has a Family!
	fam2, err := svc.CreateFamily(ctxUser("bob"), &idv1.CreateFamilyRequest{Name: "Bob Family"})
	if err != nil {
		t.Fatalf("Bob CreateFamily failed: %v", err)
	}
	invResp, err := svc.CreateInvite(ctxUser("bob"), &idv1.CreateInviteRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_FAMILY,
		GroupId:   fam2.GetFamily().GetId(),
		Role:      idv1.GroupRole_GROUP_ROLE_MEMBER,
		MaxUses:   2,
	})
	if err != nil {
		t.Fatalf("CreateInvite failed: %v", err)
	}
	_, err = svc.AcceptInvite(ctxUser("alice"), &idv1.AcceptInviteRequest{
		CodeOrToken: invResp.GetInvite().GetShortCode(),
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition when joining second family via invite, got %v", err)
	}

	// Alice simultaneously belongs to 1 Family AND >= 3 Teams!
	teamNames := []string{"Core Engineering", "HomeLab Ops", "Media Club", "Design Guild"}
	for _, name := range teamNames {
		_, err := svc.CreateTeam(ctxUser("alice"), &idv1.CreateTeamRequest{
			Name: name,
			AppPermissions: []*idv1.AppPermission{
				{AppId: "oxwald-media", Scopes: []string{"media.read"}},
			},
		})
		if err != nil {
			t.Fatalf("CreateTeam %q failed: %v", name, err)
		}
	}

	myGroups, err := svc.GetMyGroups(ctxUser("alice"), &idv1.GetMyGroupsRequest{})
	if err != nil {
		t.Fatalf("GetMyGroups failed: %v", err)
	}
	if myGroups.GetFamily() == nil || myGroups.GetFamily().GetId() != fam1.GetFamily().GetId() {
		t.Fatalf("expected alice's single family, got %+v", myGroups.GetFamily())
	}
	if len(myGroups.GetTeams()) != 4 {
		t.Fatalf("expected alice to belong to 4 teams, got %d", len(myGroups.GetTeams()))
	}
}

func TestInviteRolesAndMemberRemovalCallback(t *testing.T) {
	store := newMemGroupStore()
	var events []MembershipEvent
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	svc := NewService(
		store,
		WithIssuerURL("https://oxwald.ru/pass"),
		WithClock(func() time.Time { return now }),
		WithOnMemberRemoved(func(_ context.Context, ev MembershipEvent) {
			events = append(events, ev)
		}),
	)

	teamResp, err := svc.CreateTeam(ctxUser("owner"), &idv1.CreateTeamRequest{Name: "Platform"})
	if err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}
	teamID := teamResp.GetTeam().GetId()

	// Create invite for Bob as MEMBER and Carol as ADMIN.
	invBob, err := svc.CreateInvite(ctxUser("owner"), &idv1.CreateInviteRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
		Role:      idv1.GroupRole_GROUP_ROLE_MEMBER,
		ExpiresAt: timestamppb.New(now.Add(24 * time.Hour)),
		MaxUses:   1,
	})
	if err != nil {
		t.Fatalf("CreateInvite bob failed: %v", err)
	}
	if _, err := svc.AcceptInvite(ctxUser("bob"), &idv1.AcceptInviteRequest{CodeOrToken: invBob.GetInvite().GetShortCode()}); err != nil {
		t.Fatalf("Bob AcceptInvite failed: %v", err)
	}

	// Exhausted invite cannot be reused.
	if _, err := svc.AcceptInvite(ctxUser("dave"), &idv1.AcceptInviteRequest{CodeOrToken: invBob.GetInvite().GetShortCode()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition for exhausted invite, got %v", err)
	}

	// Bob (MEMBER) cannot create invites or remove members.
	if _, err := svc.CreateInvite(ctxUser("bob"), &idv1.CreateInviteRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for MEMBER creating invite, got %v", err)
	}

	// Owner promotes Bob to ADMIN.
	upd, err := svc.UpdateMemberRole(ctxUser("owner"), &idv1.UpdateMemberRoleRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
		UserId:    "bob",
		Role:      idv1.GroupRole_GROUP_ROLE_ADMIN,
	})
	if err != nil {
		t.Fatalf("UpdateMemberRole failed: %v", err)
	}
	if upd.GetMember().GetRole() != idv1.GroupRole_GROUP_ROLE_ADMIN {
		t.Fatalf("expected ADMIN role, got %v", upd.GetMember().GetRole())
	}

	// Owner cannot leave while Bob is still in the team.
	if _, err := svc.LeaveGroup(ctxUser("owner"), &idv1.LeaveGroupRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition when owner leaves non-empty group, got %v", err)
	}

	// Owner removes Bob -> callback fires!
	rem, err := svc.RemoveMember(ctxUser("owner"), &idv1.RemoveMemberRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
		UserId:    "bob",
	})
	if err != nil || !rem.GetRemoved() {
		t.Fatalf("RemoveMember failed: %v", err)
	}
	if len(events) != 1 || events[0].UserID != "bob" || events[0].Reason != "removed" {
		t.Fatalf("expected removal callback for bob, got %+v", events)
	}

	// Now owner is the sole member and can leave.
	left, err := svc.LeaveGroup(ctxUser("owner"), &idv1.LeaveGroupRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
		GroupId:   teamID,
	})
	if err != nil || !left.GetLeft() {
		t.Fatalf("LeaveGroup failed: %v", err)
	}
	if len(events) != 2 || events[1].UserID != "owner" || events[1].Reason != "left" {
		t.Fatalf("expected leave callback for owner, got %+v", events)
	}
}
