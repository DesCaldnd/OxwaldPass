package registration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/google/uuid"
)

// Mode controls how new users can register on the OxwaldPass instance.
type Mode string

const (
	ModeInviteOnly    Mode = "INVITE_ONLY"
	ModeApprovalQueue Mode = "APPROVAL_QUEUE"
	ModeClosed        Mode = "CLOSED"
)

const (
	TargetNone   = "NONE"
	TargetFamily = "FAMILY"
	TargetTeam   = "TEAM"

	RequestPending  = "PENDING"
	RequestApproved = "APPROVED"
	RequestRejected = "REJECTED"

	DefaultInviteTTL   = 7 * 24 * time.Hour
	inviteCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var (
	ErrInvalidMode            = errors.New("registration: invalid registration mode")
	ErrRegistrationClosed     = errors.New("registration: registration is closed")
	ErrModeNotApprovalQueue   = errors.New("registration: approval queue mode is not enabled")
	ErrInvalidInput           = errors.New("registration: invalid input")
	ErrInvalidEmail           = errors.New("registration: valid email address is required")
	ErrEmailTaken             = errors.New("registration: email already registered")
	ErrUsernameTaken          = errors.New("registration: username already taken")
	ErrInviteNotFound         = errors.New("registration: invite not found")
	ErrInviteRevoked          = errors.New("registration: invite has been revoked")
	ErrInviteExpired          = errors.New("registration: invite has expired")
	ErrInviteExhausted        = errors.New("registration: invite max uses reached")
	ErrAccessRequestNotFound  = errors.New("registration: access request not found")
	ErrAccessRequestProcessed = errors.New("registration: access request already reviewed")
)

// Invite mirrors the invites table.
type Invite struct {
	ID              uuid.UUID
	Code            string // OXW-XXXX
	Token           string // 32-byte base64url token
	CreatedBy       uuid.UUID
	TargetGroupType string // NONE | FAMILY | TEAM
	TargetGroupID   *uuid.UUID
	TargetRole      string
	MaxUses         int
	UsedCount       int
	ExpiresAt       time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
}

// AccessRequest mirrors the access_requests table.
type AccessRequest struct {
	ID           uuid.UUID
	Username     string
	Email        string
	DisplayName  string
	PasswordHash string
	Note         string
	Status       string // PENDING | APPROVED | REJECTED
	ReviewedBy   *uuid.UUID
	ReviewedAt   *time.Time
	CreatedAt    time.Time
}

// User represents a newly registered user account.
type User struct {
	ID           uuid.UUID
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	IsOwner      bool
	CreatedAt    time.Time
}

// CreateInviteInput configures a new invite.
type CreateInviteInput struct {
	CreatedBy       uuid.UUID
	TargetGroupType string
	TargetGroupID   *uuid.UUID
	TargetRole      string
	MaxUses         int
	ExpiresAt       time.Time
}

// RegisterWithInviteInput holds the registration payload for an invited user.
type RegisterWithInviteInput struct {
	InviteCodeOrToken string
	Username          string
	Email             string
	DisplayName       string
	Password          string
}

// AccessRequestInput holds a prospective user's approval-queue request.
type AccessRequestInput struct {
	Username    string
	Email       string
	DisplayName string
	Password    string
	Note        string
}

// Store abstracts PostgreSQL persistence for registration flows.
type Store interface {
	GetMode(ctx context.Context) (Mode, error)
	SetMode(ctx context.Context, mode Mode, updatedAt time.Time) error

	CreateInvite(ctx context.Context, inv Invite) error
	GetInviteByCodeOrToken(ctx context.Context, codeOrToken string) (Invite, error)
	ListInvites(ctx context.Context, createdBy *uuid.UUID) ([]Invite, error)
	RevokeInvite(ctx context.Context, id uuid.UUID, revokedAt time.Time) error

	UserExistsByEmailOrUsername(ctx context.Context, email, username string) (emailTaken, usernameTaken bool, err error)

	// RegisterUserWithInvite atomically creates the user, increments invite used_count,
	// and inserts into family_members or team_members if target_group_type != NONE.
	RegisterUserWithInvite(ctx context.Context, user User, inviteID uuid.UUID, now time.Time) error

	CreateAccessRequest(ctx context.Context, req AccessRequest) error
	ListAccessRequests(ctx context.Context, status string) ([]AccessRequest, error)
	ApproveAccessRequest(ctx context.Context, requestID, reviewerID uuid.UUID, newUserID uuid.UUID, now time.Time) (User, error)
	RejectAccessRequest(ctx context.Context, requestID, reviewerID uuid.UUID, now time.Time) error
}

// Service implements registration mode management, invites, approval queue, and user signup.
type Service struct {
	store Store
	now   func() time.Time
}

// NewService creates a registration Service backed by store.
func NewService(store Store) *Service {
	if store == nil {
		store = NewMemoryStore()
	}
	return &Service{
		store: store,
		now:   time.Now,
	}
}

// SetClock overrides the clock used by Service (primarily for tests).
func (s *Service) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

// GetMode returns the active registration mode.
func (s *Service) GetMode(ctx context.Context) (Mode, error) {
	return s.store.GetMode(ctx)
}

// SetMode updates the active registration mode.
func (s *Service) SetMode(ctx context.Context, mode Mode) error {
	switch mode {
	case ModeInviteOnly, ModeApprovalQueue, ModeClosed:
	default:
		return ErrInvalidMode
	}
	return s.store.SetMode(ctx, mode, s.now().UTC())
}

// CreateInvite generates a new invite with an OXW-XXXX short code and 32-byte URL-safe token.
func (s *Service) CreateInvite(ctx context.Context, in CreateInviteInput) (*Invite, error) {
	if in.CreatedBy == uuid.Nil {
		return nil, fmt.Errorf("%w: created_by is required", ErrInvalidInput)
	}
	groupType := strings.ToUpper(strings.TrimSpace(in.TargetGroupType))
	if groupType == "" {
		groupType = TargetNone
	}
	role := strings.ToUpper(strings.TrimSpace(in.TargetRole))

	switch groupType {
	case TargetNone:
		in.TargetGroupID = nil
		role = ""
	case TargetFamily:
		if in.TargetGroupID == nil || *in.TargetGroupID == uuid.Nil {
			return nil, fmt.Errorf("%w: target_group_id required for FAMILY invite", ErrInvalidInput)
		}
		if role == "" {
			role = "MEMBER"
		}
		if role != "OWNER" && role != "ADULT" && role != "MEMBER" {
			return nil, fmt.Errorf("%w: invalid family role %q", ErrInvalidInput, role)
		}
	case TargetTeam:
		if in.TargetGroupID == nil || *in.TargetGroupID == uuid.Nil {
			return nil, fmt.Errorf("%w: target_group_id required for TEAM invite", ErrInvalidInput)
		}
		if role == "" {
			role = "MEMBER"
		}
		if role != "OWNER" && role != "ADMIN" && role != "MEMBER" && role != "GUEST" {
			return nil, fmt.Errorf("%w: invalid team role %q", ErrInvalidInput, role)
		}
	default:
		return nil, fmt.Errorf("%w: invalid target_group_type %q", ErrInvalidInput, groupType)
	}

	maxUses := in.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}

	now := s.now().UTC()
	expiresAt := in.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = now.Add(DefaultInviteTTL)
	}
	if !expiresAt.After(now) {
		return nil, fmt.Errorf("%w: expires_at must be in the future", ErrInvalidInput)
	}

	code, err := generateInviteCode()
	if err != nil {
		return nil, err
	}
	token, err := generateInviteToken()
	if err != nil {
		return nil, err
	}

	inv := Invite{
		ID:              db.NewUUIDv7(),
		Code:            code,
		Token:           token,
		CreatedBy:       in.CreatedBy,
		TargetGroupType: groupType,
		TargetGroupID:   in.TargetGroupID,
		TargetRole:      role,
		MaxUses:         maxUses,
		UsedCount:       0,
		ExpiresAt:       expiresAt,
		CreatedAt:       now,
	}
	if err := s.store.CreateInvite(ctx, inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

// ListInvites returns invites, optionally filtered by creator.
func (s *Service) ListInvites(ctx context.Context, createdBy *uuid.UUID) ([]Invite, error) {
	return s.store.ListInvites(ctx, createdBy)
}

// RevokeInvite marks an invite as revoked.
func (s *Service) RevokeInvite(ctx context.Context, inviteID uuid.UUID) error {
	return s.store.RevokeInvite(ctx, inviteID, s.now().UTC())
}

// RegisterWithInvite validates an invite and registers a new user, automatically joining the target group if configured.
func (s *Service) RegisterWithInvite(ctx context.Context, in RegisterWithInviteInput) (*User, error) {
	mode, err := s.store.GetMode(ctx)
	if err != nil {
		return nil, err
	}
	if mode == ModeClosed {
		return nil, ErrRegistrationClosed
	}

	username, email, displayName, err := validateUserRegistrationFields(in.Username, in.Email, in.DisplayName, in.Password)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.InviteCodeOrToken) == "" {
		return nil, ErrInviteNotFound
	}

	inv, err := s.store.GetInviteByCodeOrToken(ctx, strings.TrimSpace(in.InviteCodeOrToken))
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if inv.RevokedAt != nil {
		return nil, ErrInviteRevoked
	}
	if !now.Before(inv.ExpiresAt) {
		return nil, ErrInviteExpired
	}
	if inv.UsedCount >= inv.MaxUses {
		return nil, ErrInviteExhausted
	}

	emailTaken, usernameTaken, err := s.store.UserExistsByEmailOrUsername(ctx, email, username)
	if err != nil {
		return nil, err
	}
	if emailTaken {
		return nil, ErrEmailTaken
	}
	if usernameTaken {
		return nil, ErrUsernameTaken
	}

	passwordHash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	user := User{
		ID:           db.NewUUIDv7(),
		Username:     username,
		DisplayName:  displayName,
		Email:        email,
		PasswordHash: passwordHash,
		CreatedAt:    now,
	}
	if err := s.store.RegisterUserWithInvite(ctx, user, inv.ID, now); err != nil {
		return nil, err
	}
	return &user, nil
}

// SubmitAccessRequest creates a pending access request when the instance is in APPROVAL_QUEUE mode.
func (s *Service) SubmitAccessRequest(ctx context.Context, in AccessRequestInput) (*AccessRequest, error) {
	mode, err := s.store.GetMode(ctx)
	if err != nil {
		return nil, err
	}
	if mode == ModeClosed {
		return nil, ErrRegistrationClosed
	}
	if mode != ModeApprovalQueue {
		return nil, ErrModeNotApprovalQueue
	}

	username, email, displayName, err := validateUserRegistrationFields(in.Username, in.Email, in.DisplayName, in.Password)
	if err != nil {
		return nil, err
	}

	emailTaken, usernameTaken, err := s.store.UserExistsByEmailOrUsername(ctx, email, username)
	if err != nil {
		return nil, err
	}
	if emailTaken {
		return nil, ErrEmailTaken
	}
	if usernameTaken {
		return nil, ErrUsernameTaken
	}

	passwordHash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	req := AccessRequest{
		ID:           db.NewUUIDv7(),
		Username:     username,
		Email:        email,
		DisplayName:  displayName,
		PasswordHash: passwordHash,
		Note:         strings.TrimSpace(in.Note),
		Status:       RequestPending,
		CreatedAt:    s.now().UTC(),
	}
	if err := s.store.CreateAccessRequest(ctx, req); err != nil {
		return nil, err
	}
	return &req, nil
}

// ListAccessRequests lists access requests, optionally filtered by status (PENDING/APPROVED/REJECTED).
func (s *Service) ListAccessRequests(ctx context.Context, status string) ([]AccessRequest, error) {
	return s.store.ListAccessRequests(ctx, strings.ToUpper(strings.TrimSpace(status)))
}

// ApproveAccessRequest approves a pending access request and creates the user account.
func (s *Service) ApproveAccessRequest(ctx context.Context, requestID, reviewerID uuid.UUID) (*User, error) {
	if requestID == uuid.Nil || reviewerID == uuid.Nil {
		return nil, ErrInvalidInput
	}
	u, err := s.store.ApproveAccessRequest(ctx, requestID, reviewerID, db.NewUUIDv7(), s.now().UTC())
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// RejectAccessRequest rejects a pending access request.
func (s *Service) RejectAccessRequest(ctx context.Context, requestID, reviewerID uuid.UUID) error {
	if requestID == uuid.Nil || reviewerID == uuid.Nil {
		return ErrInvalidInput
	}
	return s.store.RejectAccessRequest(ctx, requestID, reviewerID, s.now().UTC())
}

func validateUserRegistrationFields(username, email, displayName, password string) (string, string, string, error) {
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(strings.ToLower(email))
	displayName = strings.TrimSpace(displayName)

	if len(username) < 2 || len(username) > 64 {
		return "", "", "", fmt.Errorf("%w: username must be 2..64 characters", ErrInvalidInput)
	}
	if email == "" {
		return "", "", "", ErrInvalidEmail
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !strings.Contains(email, "@") {
		return "", "", "", ErrInvalidEmail
	}
	if len(password) < 8 {
		return "", "", "", fmt.Errorf("%w: password must be at least 8 characters", ErrInvalidInput)
	}
	if displayName == "" {
		displayName = username
	}
	return username, email, displayName, nil
}

func generateInviteCode() (string, error) {
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("registration: generate invite code: %w", err)
	}
	var b strings.Builder
	b.WriteString("OXW-")
	for _, v := range raw {
		b.WriteByte(inviteCodeAlphabet[int(v)%len(inviteCodeAlphabet)])
	}
	return b.String(), nil
}

func generateInviteToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("registration: generate invite token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// MemoryStore is a thread-safe in-memory Store implementation for unit tests.
type MemoryStore struct {
	mu             sync.RWMutex
	mode           Mode
	invites        map[uuid.UUID]Invite
	requests       map[uuid.UUID]AccessRequest
	users          map[uuid.UUID]User
	familyMembers  map[uuid.UUID]FamilyMembership
	teamMembers    map[string]TeamMembership // key: teamID:userID
}

// FamilyMembership records a user's family membership (for assertions in tests).
type FamilyMembership struct {
	UserID   uuid.UUID
	FamilyID uuid.UUID
	Role     string
}

// TeamMembership records a user's team membership (for assertions in tests).
type TeamMembership struct {
	TeamID uuid.UUID
	UserID uuid.UUID
	Role   string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		mode:          ModeInviteOnly,
		invites:       make(map[uuid.UUID]Invite),
		requests:      make(map[uuid.UUID]AccessRequest),
		users:         make(map[uuid.UUID]User),
		familyMembers: make(map[uuid.UUID]FamilyMembership),
		teamMembers:   make(map[string]TeamMembership),
	}
}

func (s *MemoryStore) GetFamilyMembership(userID uuid.UUID) (FamilyMembership, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.familyMembers[userID]
	return m, ok
}

func (s *MemoryStore) GetTeamMembership(teamID, userID uuid.UUID) (TeamMembership, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.teamMembers[teamID.String()+":"+userID.String()]
	return m, ok
}

func (s *MemoryStore) GetMode(_ context.Context) (Mode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mode, nil
}

func (s *MemoryStore) SetMode(_ context.Context, mode Mode, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = mode
	return nil
}

func (s *MemoryStore) CreateInvite(_ context.Context, inv Invite) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invites[inv.ID] = inv
	return nil
}

func (s *MemoryStore) GetInviteByCodeOrToken(_ context.Context, codeOrToken string) (Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	upper := strings.ToUpper(codeOrToken)
	for _, inv := range s.invites {
		if inv.Token == codeOrToken || strings.ToUpper(inv.Code) == upper {
			return inv, nil
		}
	}
	return Invite{}, ErrInviteNotFound
}

func (s *MemoryStore) ListInvites(_ context.Context, createdBy *uuid.UUID) ([]Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Invite
	for _, inv := range s.invites {
		if createdBy != nil && inv.CreatedBy != *createdBy {
			continue
		}
		out = append(out, inv)
	}
	return out, nil
}

func (s *MemoryStore) RevokeInvite(_ context.Context, id uuid.UUID, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invites[id]
	if !ok {
		return ErrInviteNotFound
	}
	t := revokedAt
	inv.RevokedAt = &t
	s.invites[id] = inv
	return nil
}

func (s *MemoryStore) UserExistsByEmailOrUsername(_ context.Context, email, username string) (bool, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var emailTaken, usernameTaken bool
	for _, u := range s.users {
		if strings.EqualFold(u.Email, email) {
			emailTaken = true
		}
		if strings.EqualFold(u.Username, username) {
			usernameTaken = true
		}
	}
	return emailTaken, usernameTaken, nil
}

func (s *MemoryStore) RegisterUserWithInvite(_ context.Context, user User, inviteID uuid.UUID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	inv, ok := s.invites[inviteID]
	if !ok {
		return ErrInviteNotFound
	}
	if inv.RevokedAt != nil {
		return ErrInviteRevoked
	}
	if !now.Before(inv.ExpiresAt) {
		return ErrInviteExpired
	}
	if inv.UsedCount >= inv.MaxUses {
		return ErrInviteExhausted
	}
	for _, u := range s.users {
		if strings.EqualFold(u.Email, user.Email) {
			return ErrEmailTaken
		}
		if strings.EqualFold(u.Username, user.Username) {
			return ErrUsernameTaken
		}
	}

	inv.UsedCount++
	s.invites[inviteID] = inv
	s.users[user.ID] = user

	if inv.TargetGroupType == TargetFamily && inv.TargetGroupID != nil {
		s.familyMembers[user.ID] = FamilyMembership{
			UserID:   user.ID,
			FamilyID: *inv.TargetGroupID,
			Role:     inv.TargetRole,
		}
	} else if inv.TargetGroupType == TargetTeam && inv.TargetGroupID != nil {
		key := inv.TargetGroupID.String() + ":" + user.ID.String()
		s.teamMembers[key] = TeamMembership{
			TeamID: *inv.TargetGroupID,
			UserID: user.ID,
			Role:   inv.TargetRole,
		}
	}
	return nil
}

func (s *MemoryStore) CreateAccessRequest(_ context.Context, req AccessRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[req.ID] = req
	return nil
}

func (s *MemoryStore) ListAccessRequests(_ context.Context, status string) ([]AccessRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []AccessRequest
	for _, r := range s.requests {
		if status != "" && r.Status != status {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *MemoryStore) ApproveAccessRequest(_ context.Context, requestID, reviewerID, newUserID uuid.UUID, now time.Time) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[requestID]
	if !ok {
		return User{}, ErrAccessRequestNotFound
	}
	if req.Status != RequestPending {
		return User{}, ErrAccessRequestProcessed
	}
	for _, u := range s.users {
		if strings.EqualFold(u.Email, req.Email) {
			return User{}, ErrEmailTaken
		}
		if strings.EqualFold(u.Username, req.Username) {
			return User{}, ErrUsernameTaken
		}
	}

	req.Status = RequestApproved
	rev := reviewerID
	t := now
	req.ReviewedBy = &rev
	req.ReviewedAt = &t
	s.requests[requestID] = req

	u := User{
		ID:           newUserID,
		Username:     req.Username,
		DisplayName:  req.DisplayName,
		Email:        req.Email,
		PasswordHash: req.PasswordHash,
		CreatedAt:    now,
	}
	s.users[u.ID] = u
	return u, nil
}

func (s *MemoryStore) RejectAccessRequest(_ context.Context, requestID, reviewerID uuid.UUID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[requestID]
	if !ok {
		return ErrAccessRequestNotFound
	}
	if req.Status != RequestPending {
		return ErrAccessRequestProcessed
	}
	req.Status = RequestRejected
	rev := reviewerID
	t := now
	req.ReviewedBy = &rev
	req.ReviewedAt = &t
	s.requests[requestID] = req
	return nil
}
