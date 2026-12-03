package registration

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/google/uuid"
)

func TestModeManagement(t *testing.T) {
	ctx := context.Background()
	svc := NewService(NewMemoryStore())

	mode, err := svc.GetMode(ctx)
	if err != nil || mode != ModeInviteOnly {
		t.Fatalf("expected default INVITE_ONLY, got %q err=%v", mode, err)
	}
	if err := svc.SetMode(ctx, ModeApprovalQueue); err != nil {
		t.Fatalf("SetMode APPROVAL_QUEUE: %v", err)
	}
	if mode, _ := svc.GetMode(ctx); mode != ModeApprovalQueue {
		t.Fatalf("expected APPROVAL_QUEUE, got %q", mode)
	}
	if err := svc.SetMode(ctx, Mode("OPEN")); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("expected ErrInvalidMode, got %v", err)
	}
}

func TestInviteCreationAndGroupAutoJoin(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	svc := NewService(store)

	ownerID := uuid.New()
	familyID := uuid.New()
	teamID := uuid.New()

	// 1. Family invite
	famInv, err := svc.CreateInvite(ctx, CreateInviteInput{
		CreatedBy:       ownerID,
		TargetGroupType: TargetFamily,
		TargetGroupID:   &familyID,
		TargetRole:      "ADULT",
		MaxUses:         1,
	})
	if err != nil {
		t.Fatalf("CreateInvite(FAMILY): %v", err)
	}
	if !strings.HasPrefix(famInv.Code, "OXW-") || len(famInv.Code) != 8 {
		t.Fatalf("unexpected short code: %q", famInv.Code)
	}
	if len(famInv.Token) < 40 {
		t.Fatalf("expected 32-byte base64url token, got len %d", len(famInv.Token))
	}

	// Register using lowercase short code
	u1, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: strings.ToLower(famInv.Code),
		Username:          "bob",
		Email:             "Bob@Oxwald.ru",
		DisplayName:       "Bob",
		Password:          "SuperSecretPass123",
	})
	if err != nil {
		t.Fatalf("RegisterWithInvite(FAMILY): %v", err)
	}
	if u1.Email != "bob@oxwald.ru" {
		t.Fatalf("expected normalized email, got %q", u1.Email)
	}
	ok, err := auth.VerifyPassword("SuperSecretPass123", u1.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("expected Argon2id password hash to verify, ok=%v err=%v", ok, err)
	}
	fm, ok := store.GetFamilyMembership(u1.ID)
	if !ok || fm.FamilyID != familyID || fm.Role != "ADULT" {
		t.Fatalf("expected automatic family membership, got %+v ok=%v", fm, ok)
	}

	// Exhausted invite (max_uses=1) must fail
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: famInv.Token,
		Username:          "charlie",
		Email:             "charlie@oxwald.ru",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrInviteExhausted) {
		t.Fatalf("expected ErrInviteExhausted, got %v", err)
	}

	// 2. Team invite with URL token
	teamInv, err := svc.CreateInvite(ctx, CreateInviteInput{
		CreatedBy:       ownerID,
		TargetGroupType: TargetTeam,
		TargetGroupID:   &teamID,
		TargetRole:      "ADMIN",
		MaxUses:         2,
	})
	if err != nil {
		t.Fatalf("CreateInvite(TEAM): %v", err)
	}

	// Duplicate email must fail
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: teamInv.Token,
		Username:          "bob2",
		Email:             "bob@oxwald.ru",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("expected ErrEmailTaken, got %v", err)
	}

	// Missing/invalid email must fail
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: teamInv.Token,
		Username:          "dave",
		Email:             "not-an-email",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}

	u2, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: teamInv.Token,
		Username:          "dave",
		Email:             "dave@oxwald.ru",
		Password:          "SuperSecretPass123",
	})
	if err != nil {
		t.Fatalf("RegisterWithInvite(TEAM): %v", err)
	}
	tm, ok := store.GetTeamMembership(teamID, u2.ID)
	if !ok || tm.Role != "ADMIN" {
		t.Fatalf("expected automatic team membership ADMIN, got %+v ok=%v", tm, ok)
	}

	// Revoke invite -> further uses fail
	if err := svc.RevokeInvite(ctx, teamInv.ID); err != nil {
		t.Fatalf("RevokeInvite: %v", err)
	}
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: teamInv.Code,
		Username:          "eve",
		Email:             "eve@oxwald.ru",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrInviteRevoked) {
		t.Fatalf("expected ErrInviteRevoked, got %v", err)
	}
}

func TestInviteExpiryAndClosedMode(t *testing.T) {
	ctx := context.Background()
	svc := NewService(NewMemoryStore())
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	inv, err := svc.CreateInvite(ctx, CreateInviteInput{
		CreatedBy: uuid.New(),
		MaxUses:   5,
		ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Advance past expiry
	svc.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: inv.Code,
		Username:          "frank",
		Email:             "frank@oxwald.ru",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrInviteExpired) {
		t.Fatalf("expected ErrInviteExpired, got %v", err)
	}

	// CLOSED mode rejects all registrations
	_ = svc.SetMode(ctx, ModeClosed)
	if _, err := svc.RegisterWithInvite(ctx, RegisterWithInviteInput{
		InviteCodeOrToken: inv.Code,
		Username:          "frank",
		Email:             "frank@oxwald.ru",
		Password:          "SuperSecretPass123",
	}); !errors.Is(err, ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed, got %v", err)
	}
}

func TestApprovalQueueFlow(t *testing.T) {
	ctx := context.Background()
	svc := NewService(NewMemoryStore())
	ownerID := uuid.New()

	// Rejected in INVITE_ONLY mode
	if _, err := svc.SubmitAccessRequest(ctx, AccessRequestInput{
		Username: "grace",
		Email:    "grace@oxwald.ru",
		Password: "SuperSecretPass123",
	}); !errors.Is(err, ErrModeNotApprovalQueue) {
		t.Fatalf("expected ErrModeNotApprovalQueue, got %v", err)
	}

	// Enable APPROVAL_QUEUE
	if err := svc.SetMode(ctx, ModeApprovalQueue); err != nil {
		t.Fatalf("SetMode: %v", err)
	}

	req1, err := svc.SubmitAccessRequest(ctx, AccessRequestInput{
		Username:    "grace",
		Email:       "grace@oxwald.ru",
		DisplayName: "Grace",
		Password:    "SuperSecretPass123",
		Note:        "Friend from work",
	})
	if err != nil {
		t.Fatalf("SubmitAccessRequest 1: %v", err)
	}

	req2, err := svc.SubmitAccessRequest(ctx, AccessRequestInput{
		Username: "mallory",
		Email:    "mallory@oxwald.ru",
		Password: "SuperSecretPass123",
	})
	if err != nil {
		t.Fatalf("SubmitAccessRequest 2: %v", err)
	}

	pending, err := svc.ListAccessRequests(ctx, RequestPending)
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 pending requests, got %d err=%v", len(pending), err)
	}

	// Approve req1
	createdUser, err := svc.ApproveAccessRequest(ctx, req1.ID, ownerID)
	if err != nil {
		t.Fatalf("ApproveAccessRequest: %v", err)
	}
	if createdUser.Username != "grace" || createdUser.Email != "grace@oxwald.ru" {
		t.Fatalf("unexpected created user: %+v", createdUser)
	}
	if ok, _ := auth.VerifyPassword("SuperSecretPass123", createdUser.PasswordHash); !ok {
		t.Fatal("expected approved user's password hash to verify")
	}

	// Re-approving must fail
	if _, err := svc.ApproveAccessRequest(ctx, req1.ID, ownerID); !errors.Is(err, ErrAccessRequestProcessed) {
		t.Fatalf("expected ErrAccessRequestProcessed, got %v", err)
	}

	// Reject req2
	if err := svc.RejectAccessRequest(ctx, req2.ID, ownerID); err != nil {
		t.Fatalf("RejectAccessRequest: %v", err)
	}

	remainingPending, _ := svc.ListAccessRequests(ctx, RequestPending)
	if len(remainingPending) != 0 {
		t.Fatalf("expected 0 pending requests, got %d", len(remainingPending))
	}
}
