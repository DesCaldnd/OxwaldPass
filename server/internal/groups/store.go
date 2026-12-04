package groups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrNotFound is returned when a group, member, or invite cannot be found.
	ErrNotFound = errors.New("groups: not found")
	// ErrAlreadyInFamily is returned when a user attempts to create or join a second Family.
	ErrAlreadyInFamily = errors.New("groups: user already belongs to a family")
	// ErrAlreadyMember is returned when a user is already a member of the target Team.
	ErrAlreadyMember = errors.New("groups: user is already a member of this group")
	// ErrInviteExpired is returned when an invite has expired.
	ErrInviteExpired = errors.New("groups: invite expired")
	// ErrInviteRevoked is returned when an invite has been revoked.
	ErrInviteRevoked = errors.New("groups: invite revoked")
	// ErrInviteExhausted is returned when an invite has reached its max_uses limit.
	ErrInviteExhausted = errors.New("groups: invite max uses reached")
	// ErrOwnerCannotLeave is returned when a group owner tries to leave while other members exist.
	ErrOwnerCannotLeave = errors.New("groups: owner cannot leave while other members remain")
)

// Member represents a user's membership in a Family or Team.
type Member struct {
	UserID      string
	DisplayName string
	AvatarURL   string
	Role        idv1.GroupRole
	JoinedAt    time.Time
	ExpiresAt   *time.Time
}

// AppPermission represents scoped app permissions granted to a Team.
type AppPermission struct {
	AppID  string
	Scopes []string
}

// Family represents a Family group and its members.
type Family struct {
	ID        string
	Name      string
	OwnerID   string
	Members   []Member
	CreatedAt time.Time
}

// Team represents a Team group, its members, and its app permissions.
type Team struct {
	ID             string
	Name           string
	OwnerID        string
	Members        []Member
	AppPermissions []AppPermission
	CreatedAt      time.Time
}

// Invite represents a group invitation record.
type Invite struct {
	ID        string
	Code      string
	Token     string
	CreatedBy string
	GroupType idv1.GroupType
	GroupID   string
	Role      idv1.GroupRole
	MaxUses   uint32
	UsedCount uint32
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// Store defines persistence operations for Families, Teams, memberships, and invites.
type Store interface {
	GetUserFamily(ctx context.Context, userID string) (*Family, error)
	ListUserTeams(ctx context.Context, userID string) ([]*Team, error)
	CreateFamily(ctx context.Context, ownerID, name string) (*Family, error)
	CreateTeam(ctx context.Context, ownerID, name string, perms []AppPermission) (*Team, error)

	GetMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string) (*Member, error)
	CountMembers(ctx context.Context, groupType idv1.GroupType, groupID string) (int, error)
	UpdateMemberRole(ctx context.Context, groupType idv1.GroupType, groupID, userID string, role idv1.GroupRole, expiresAt *time.Time) (*Member, error)
	RemoveMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string, deleteGroupIfEmpty bool) error

	CreateInvite(ctx context.Context, inv Invite) (*Invite, error)
	AcceptInvite(ctx context.Context, codeOrToken, userID string, now time.Time) (*Invite, error)
}

// PGStore is a PostgreSQL-backed implementation of Store using pgxpool.Pool.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a new PGStore backed by pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) GetUserFamily(ctx context.Context, userID string) (*Family, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	const famQ = `
		SELECT f.id::text, f.name, f.owner_id::text, f.created_at
		FROM families f
		JOIN family_members fm ON fm.family_id = f.id
		WHERE fm.user_id = $1::uuid
	`
	var f Family
	err := s.pool.QueryRow(ctx, famQ, userID).Scan(&f.ID, &f.Name, &f.OwnerID, &f.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("groups: get user family: %w", err)
	}

	members, err := s.listFamilyMembers(ctx, f.ID)
	if err != nil {
		return nil, err
	}
	f.Members = members
	return &f, nil
}

func (s *PGStore) listFamilyMembers(ctx context.Context, familyID string) ([]Member, error) {
	const q = `
		SELECT fm.user_id::text, COALESCE(u.display_name, ''), COALESCE(u.avatar_url, ''), fm.role, fm.joined_at
		FROM family_members fm
		JOIN users u ON u.id = fm.user_id
		WHERE fm.family_id = $1::uuid
		ORDER BY fm.joined_at ASC
	`
	rows, err := s.pool.Query(ctx, q, familyID)
	if err != nil {
		return nil, fmt.Errorf("groups: list family members: %w", err)
	}
	defer rows.Close()

	var members []Member
	for rows.Next() {
		var m Member
		var roleStr string
		if err := rows.Scan(&m.UserID, &m.DisplayName, &m.AvatarURL, &roleStr, &m.JoinedAt); err != nil {
			return nil, fmt.Errorf("groups: scan family member: %w", err)
		}
		m.Role = dbFamilyRoleToProto(roleStr)
		members = append(members, m)
	}
	return members, rows.Err()
}

func (s *PGStore) ListUserTeams(ctx context.Context, userID string) ([]*Team, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	const q = `
		SELECT t.id::text, t.name, t.owner_id::text, t.created_at
		FROM teams t
		JOIN team_members tm ON tm.team_id = t.id
		WHERE tm.user_id = $1::uuid
		  AND (tm.expires_at IS NULL OR tm.expires_at > NOW())
		ORDER BY t.created_at ASC
	`
	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("groups: list user teams: %w", err)
	}
	defer rows.Close()

	var teams []*Team
	for rows.Next() {
		var t Team
		if err := rows.Scan(&t.ID, &t.Name, &t.OwnerID, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("groups: scan team: %w", err)
		}
		teams = append(teams, &t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, t := range teams {
		members, err := s.listTeamMembers(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		t.Members = members

		perms, err := s.listTeamAppPermissions(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		t.AppPermissions = perms
	}

	return teams, nil
}

func (s *PGStore) listTeamMembers(ctx context.Context, teamID string) ([]Member, error) {
	const q = `
		SELECT tm.user_id::text, COALESCE(u.display_name, ''), COALESCE(u.avatar_url, ''), tm.role, tm.joined_at, tm.expires_at
		FROM team_members tm
		JOIN users u ON u.id = tm.user_id
		WHERE tm.team_id = $1::uuid
		ORDER BY tm.joined_at ASC
	`
	rows, err := s.pool.Query(ctx, q, teamID)
	if err != nil {
		return nil, fmt.Errorf("groups: list team members: %w", err)
	}
	defer rows.Close()

	var members []Member
	for rows.Next() {
		var m Member
		var roleStr string
		if err := rows.Scan(&m.UserID, &m.DisplayName, &m.AvatarURL, &roleStr, &m.JoinedAt, &m.ExpiresAt); err != nil {
			return nil, fmt.Errorf("groups: scan team member: %w", err)
		}
		m.Role = dbTeamRoleToProto(roleStr)
		members = append(members, m)
	}
	return members, rows.Err()
}

func (s *PGStore) listTeamAppPermissions(ctx context.Context, teamID string) ([]AppPermission, error) {
	const q = `
		SELECT app_id, permissions_json
		FROM team_app_permissions
		WHERE team_id = $1::uuid
		ORDER BY app_id ASC
	`
	rows, err := s.pool.Query(ctx, q, teamID)
	if err != nil {
		return nil, fmt.Errorf("groups: list team app permissions: %w", err)
	}
	defer rows.Close()

	var perms []AppPermission
	for rows.Next() {
		var appID string
		var raw []byte
		if err := rows.Scan(&appID, &raw); err != nil {
			return nil, fmt.Errorf("groups: scan team app permission: %w", err)
		}
		var payload struct {
			Scopes []string `json:"scopes"`
		}
		_ = json.Unmarshal(raw, &payload)
		perms = append(perms, AppPermission{AppID: appID, Scopes: payload.Scopes})
	}
	return perms, rows.Err()
}

func (s *PGStore) CreateFamily(ctx context.Context, ownerID, name string) (*Family, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("groups: begin create family: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	famID := uuid.NewString()
	now := time.Now().UTC()

	if _, err := tx.Exec(ctx,
		`INSERT INTO families (id, name, owner_id, created_at) VALUES ($1::uuid, $2, $3::uuid, $4)`,
		famID, name, ownerID, now,
	); err != nil {
		return nil, fmt.Errorf("groups: insert family: %w", err)
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO family_members (user_id, family_id, role, joined_at) VALUES ($1::uuid, $2::uuid, 'OWNER', $3)`,
		ownerID, famID, now,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrAlreadyInFamily
		}
		return nil, fmt.Errorf("groups: insert family owner: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("groups: commit create family: %w", err)
	}

	return s.GetUserFamily(ctx, ownerID)
}

func (s *PGStore) CreateTeam(ctx context.Context, ownerID, name string, perms []AppPermission) (*Team, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("groups: begin create team: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	teamID := uuid.NewString()
	now := time.Now().UTC()

	if _, err := tx.Exec(ctx,
		`INSERT INTO teams (id, name, owner_id, created_at) VALUES ($1::uuid, $2, $3::uuid, $4)`,
		teamID, name, ownerID, now,
	); err != nil {
		return nil, fmt.Errorf("groups: insert team: %w", err)
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO team_members (team_id, user_id, role, joined_at) VALUES ($1::uuid, $2::uuid, 'OWNER', $3)`,
		teamID, ownerID, now,
	); err != nil {
		return nil, fmt.Errorf("groups: insert team owner: %w", err)
	}

	for _, p := range perms {
		raw, err := json.Marshal(struct {
			Scopes []string `json:"scopes"`
		}{Scopes: p.Scopes})
		if err != nil {
			return nil, fmt.Errorf("groups: marshal team app perms: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO team_app_permissions (team_id, app_id, permissions_json) VALUES ($1::uuid, $2, $3::jsonb)`,
			teamID, p.AppID, string(raw),
		); err != nil {
			return nil, fmt.Errorf("groups: insert team app permission: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("groups: commit create team: %w", err)
	}

	members, err := s.listTeamMembers(ctx, teamID)
	if err != nil {
		return nil, err
	}
	return &Team{
		ID:             teamID,
		Name:           name,
		OwnerID:        ownerID,
		Members:        members,
		AppPermissions: perms,
		CreatedAt:      now,
	}, nil
}

func (s *PGStore) GetMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string) (*Member, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		const q = `
			SELECT fm.user_id::text, COALESCE(u.display_name, ''), COALESCE(u.avatar_url, ''), fm.role, fm.joined_at
			FROM family_members fm
			JOIN users u ON u.id = fm.user_id
			WHERE fm.family_id = $1::uuid AND fm.user_id = $2::uuid
		`
		var m Member
		var roleStr string
		err := s.pool.QueryRow(ctx, q, groupID, userID).Scan(&m.UserID, &m.DisplayName, &m.AvatarURL, &roleStr, &m.JoinedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, fmt.Errorf("groups: get family member: %w", err)
		}
		m.Role = dbFamilyRoleToProto(roleStr)
		return &m, nil

	case idv1.GroupType_GROUP_TYPE_TEAM:
		const q = `
			SELECT tm.user_id::text, COALESCE(u.display_name, ''), COALESCE(u.avatar_url, ''), tm.role, tm.joined_at, tm.expires_at
			FROM team_members tm
			JOIN users u ON u.id = tm.user_id
			WHERE tm.team_id = $1::uuid AND tm.user_id = $2::uuid
		`
		var m Member
		var roleStr string
		err := s.pool.QueryRow(ctx, q, groupID, userID).Scan(&m.UserID, &m.DisplayName, &m.AvatarURL, &roleStr, &m.JoinedAt, &m.ExpiresAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, fmt.Errorf("groups: get team member: %w", err)
		}
		m.Role = dbTeamRoleToProto(roleStr)
		return &m, nil

	default:
		return nil, ErrNotFound
	}
}

func (s *PGStore) CountMembers(ctx context.Context, groupType idv1.GroupType, groupID string) (int, error) {
	if s.pool == nil {
		return 0, errors.New("groups: nil pgxpool")
	}

	var q string
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		q = `SELECT COUNT(*) FROM family_members WHERE family_id = $1::uuid`
	case idv1.GroupType_GROUP_TYPE_TEAM:
		q = `SELECT COUNT(*) FROM team_members WHERE team_id = $1::uuid`
	default:
		return 0, ErrNotFound
	}

	var count int
	if err := s.pool.QueryRow(ctx, q, groupID).Scan(&count); err != nil {
		return 0, fmt.Errorf("groups: count members: %w", err)
	}
	return count, nil
}

func (s *PGStore) UpdateMemberRole(ctx context.Context, groupType idv1.GroupType, groupID, userID string, role idv1.GroupRole, expiresAt *time.Time) (*Member, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		dbRole, err := protoToDBFamilyRole(role)
		if err != nil {
			return nil, err
		}
		tag, err := s.pool.Exec(ctx,
			`UPDATE family_members SET role = $3 WHERE family_id = $1::uuid AND user_id = $2::uuid`,
			groupID, userID, dbRole,
		)
		if err != nil {
			return nil, fmt.Errorf("groups: update family member role: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrNotFound
		}
		return s.GetMember(ctx, groupType, groupID, userID)

	case idv1.GroupType_GROUP_TYPE_TEAM:
		dbRole, err := protoToDBTeamRole(role)
		if err != nil {
			return nil, err
		}
		tag, err := s.pool.Exec(ctx,
			`UPDATE team_members SET role = $3, expires_at = $4 WHERE team_id = $1::uuid AND user_id = $2::uuid`,
			groupID, userID, dbRole, expiresAt,
		)
		if err != nil {
			return nil, fmt.Errorf("groups: update team member role: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrNotFound
		}
		return s.GetMember(ctx, groupType, groupID, userID)

	default:
		return nil, ErrNotFound
	}
}

func (s *PGStore) RemoveMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string, deleteGroupIfEmpty bool) error {
	if s.pool == nil {
		return errors.New("groups: nil pgxpool")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("groups: begin remove member: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		tag, err := tx.Exec(ctx,
			`DELETE FROM family_members WHERE family_id = $1::uuid AND user_id = $2::uuid`,
			groupID, userID,
		)
		if err != nil {
			return fmt.Errorf("groups: delete family member: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if deleteGroupIfEmpty {
			var remaining int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM family_members WHERE family_id = $1::uuid`, groupID).Scan(&remaining); err != nil {
				return err
			}
			if remaining == 0 {
				if _, err := tx.Exec(ctx, `DELETE FROM families WHERE id = $1::uuid`, groupID); err != nil {
					return err
				}
			}
		}

	case idv1.GroupType_GROUP_TYPE_TEAM:
		tag, err := tx.Exec(ctx,
			`DELETE FROM team_members WHERE team_id = $1::uuid AND user_id = $2::uuid`,
			groupID, userID,
		)
		if err != nil {
			return fmt.Errorf("groups: delete team member: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if deleteGroupIfEmpty {
			var remaining int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM team_members WHERE team_id = $1::uuid`, groupID).Scan(&remaining); err != nil {
				return err
			}
			if remaining == 0 {
				if _, err := tx.Exec(ctx, `DELETE FROM teams WHERE id = $1::uuid`, groupID); err != nil {
					return err
				}
			}
		}

	default:
		return ErrNotFound
	}

	return tx.Commit(ctx)
}

func (s *PGStore) CreateInvite(ctx context.Context, inv Invite) (*Invite, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	groupTypeStr := protoGroupTypeToDB(inv.GroupType)
	var roleStr string
	var err error
	if inv.GroupType == idv1.GroupType_GROUP_TYPE_FAMILY {
		roleStr, err = protoToDBFamilyRole(inv.Role)
	} else {
		roleStr, err = protoToDBTeamRole(inv.Role)
	}
	if err != nil {
		return nil, err
	}

	if inv.ID == "" {
		inv.ID = uuid.NewString()
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now().UTC()
	}

	const q = `
		INSERT INTO invites (id, code, token, created_by, target_group_type, target_group_id, target_role, max_uses, used_count, expires_at, created_at)
		VALUES ($1::uuid, $2, $3, $4::uuid, $5, $6::uuid, $7, $8, 0, $9, $10)
	`
	if _, err := s.pool.Exec(ctx, q,
		inv.ID, inv.Code, inv.Token, inv.CreatedBy, groupTypeStr, inv.GroupID, roleStr, int(inv.MaxUses), inv.ExpiresAt, inv.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("groups: insert invite: %w", err)
	}

	cp := inv
	return &cp, nil
}

func (s *PGStore) AcceptInvite(ctx context.Context, codeOrToken, userID string, now time.Time) (*Invite, error) {
	if s.pool == nil {
		return nil, errors.New("groups: nil pgxpool")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("groups: begin accept invite: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		SELECT id::text, code, token, created_by::text, target_group_type, target_group_id::text, target_role, max_uses, used_count, expires_at, revoked_at, created_at
		FROM invites
		WHERE code = $1 OR token = $1
		FOR UPDATE
	`
	var (
		inv          Invite
		groupTypeStr string
		groupID      *string
		roleStr      string
		maxUses      int
		usedCount    int
	)
	err = tx.QueryRow(ctx, q, codeOrToken).Scan(
		&inv.ID, &inv.Code, &inv.Token, &inv.CreatedBy,
		&groupTypeStr, &groupID, &roleStr, &maxUses, &usedCount,
		&inv.ExpiresAt, &inv.RevokedAt, &inv.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("groups: select invite: %w", err)
	}

	if inv.RevokedAt != nil {
		return nil, ErrInviteRevoked
	}
	if !now.Before(inv.ExpiresAt) {
		return nil, ErrInviteExpired
	}
	if usedCount >= maxUses {
		return nil, ErrInviteExhausted
	}
	if groupID == nil || *groupID == "" {
		return nil, ErrNotFound
	}

	inv.GroupType = dbGroupTypeToProto(groupTypeStr)
	inv.GroupID = *groupID
	inv.MaxUses = uint32(maxUses)
	inv.UsedCount = uint32(usedCount)

	switch inv.GroupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		inv.Role = dbFamilyRoleToProto(roleStr)
		if _, err := tx.Exec(ctx,
			`INSERT INTO family_members (user_id, family_id, role, joined_at) VALUES ($1::uuid, $2::uuid, $3, $4)`,
			userID, inv.GroupID, roleStr, now,
		); err != nil {
			if isUniqueViolation(err) {
				return nil, ErrAlreadyInFamily
			}
			return nil, fmt.Errorf("groups: join family via invite: %w", err)
		}

	case idv1.GroupType_GROUP_TYPE_TEAM:
		inv.Role = dbTeamRoleToProto(roleStr)
		if _, err := tx.Exec(ctx,
			`INSERT INTO team_members (team_id, user_id, role, joined_at) VALUES ($1::uuid, $2::uuid, $3, $4)`,
			inv.GroupID, userID, roleStr, now,
		); err != nil {
			if isUniqueViolation(err) {
				return nil, ErrAlreadyMember
			}
			return nil, fmt.Errorf("groups: join team via invite: %w", err)
		}

	default:
		return nil, ErrNotFound
	}

	if _, err := tx.Exec(ctx,
		`UPDATE invites SET used_count = used_count + 1 WHERE id = $1::uuid`,
		inv.ID,
	); err != nil {
		return nil, fmt.Errorf("groups: increment invite used_count: %w", err)
	}
	inv.UsedCount++

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("groups: commit accept invite: %w", err)
	}
	return &inv, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func protoGroupTypeToDB(gt idv1.GroupType) string {
	switch gt {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		return "FAMILY"
	case idv1.GroupType_GROUP_TYPE_TEAM:
		return "TEAM"
	default:
		return "NONE"
	}
}

func dbGroupTypeToProto(s string) idv1.GroupType {
	switch strings.ToUpper(s) {
	case "FAMILY":
		return idv1.GroupType_GROUP_TYPE_FAMILY
	case "TEAM":
		return idv1.GroupType_GROUP_TYPE_TEAM
	default:
		return idv1.GroupType_GROUP_TYPE_UNSPECIFIED
	}
}

func dbFamilyRoleToProto(s string) idv1.GroupRole {
	switch strings.ToUpper(s) {
	case "OWNER":
		return idv1.GroupRole_GROUP_ROLE_OWNER
	case "ADULT", "ADMIN":
		return idv1.GroupRole_GROUP_ROLE_ADMIN
	case "MEMBER":
		return idv1.GroupRole_GROUP_ROLE_MEMBER
	default:
		return idv1.GroupRole_GROUP_ROLE_UNSPECIFIED
	}
}

func protoToDBFamilyRole(r idv1.GroupRole) (string, error) {
	switch r {
	case idv1.GroupRole_GROUP_ROLE_OWNER:
		return "OWNER", nil
	case idv1.GroupRole_GROUP_ROLE_ADMIN:
		return "ADULT", nil
	case idv1.GroupRole_GROUP_ROLE_MEMBER:
		return "MEMBER", nil
	default:
		return "", fmt.Errorf("groups: invalid family role %v", r)
	}
}

func dbTeamRoleToProto(s string) idv1.GroupRole {
	switch strings.ToUpper(s) {
	case "OWNER":
		return idv1.GroupRole_GROUP_ROLE_OWNER
	case "ADMIN":
		return idv1.GroupRole_GROUP_ROLE_ADMIN
	case "MEMBER":
		return idv1.GroupRole_GROUP_ROLE_MEMBER
	case "GUEST":
		return idv1.GroupRole_GROUP_ROLE_GUEST
	default:
		return idv1.GroupRole_GROUP_ROLE_UNSPECIFIED
	}
}

func protoToDBTeamRole(r idv1.GroupRole) (string, error) {
	switch r {
	case idv1.GroupRole_GROUP_ROLE_OWNER:
		return "OWNER", nil
	case idv1.GroupRole_GROUP_ROLE_ADMIN:
		return "ADMIN", nil
	case idv1.GroupRole_GROUP_ROLE_MEMBER:
		return "MEMBER", nil
	case idv1.GroupRole_GROUP_ROLE_GUEST:
		return "GUEST", nil
	default:
		return "", fmt.Errorf("groups: invalid team role %v", r)
	}
}
