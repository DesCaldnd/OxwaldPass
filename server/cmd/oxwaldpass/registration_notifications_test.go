package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type reviewBackendStub struct {
	user *web.User
	err  error
	call string
}

func (s *reviewBackendStub) AuthenticateToken(_ context.Context, token string) (*web.User, string, error) {
	if token != "active-first-party-session" {
		return nil, "", web.ErrUnauthorized
	}
	return s.user, "session", nil
}

func (s *reviewBackendStub) ApproveAccessRequest(_ context.Context, reviewerID, requestID string) error {
	s.call = fmt.Sprint("approve ", reviewerID, " ", requestID)
	return s.err
}

func (s *reviewBackendStub) RejectAccessRequest(_ context.Context, reviewerID, requestID string) error {
	s.call = fmt.Sprint("reject ", reviewerID, " ", requestID)
	return s.err
}

func TestRegistrationReviewDispatcher(t *testing.T) {
	ownerID, requestID, notificationID := uuid.New(), uuid.New(), uuid.New()
	owner := &web.User{ID: ownerID.String(), IsOwner: true}
	member := &web.User{ID: ownerID.String()}
	valid := ecosystem.ActionDispatch{
		NotificationID: notificationID,
		UserID:         ownerID,
		SourceAppID:    builtinPassAppID,
		TargetAppID:    builtinPassAppID,
		ActionID:       ecosystem.RegistrationApproveAction,
		PayloadJSON:    fmt.Sprintf(`{"request_id":%q}`, requestID.String()),
	}
	tests := []struct {
		name   string
		token  string
		user   *web.User
		change func(*ecosystem.ActionDispatch)
		err    error
		code   codes.Code
		review string
	}{
		{name: "approve", token: "active-first-party-session", user: owner, code: codes.OK, review: "approve"},
		{name: "reject", token: "active-first-party-session", user: owner, change: func(action *ecosystem.ActionDispatch) {
			action.ActionID = ecosystem.RegistrationRejectAction
		}, code: codes.OK, review: "reject"},
		{name: "inactive session", token: "revoked", user: owner, code: codes.Unauthenticated},
		{name: "member", token: "active-first-party-session", user: member, code: codes.PermissionDenied},
		{name: "other recipient", token: "active-first-party-session", user: owner, change: func(action *ecosystem.ActionDispatch) {
			action.UserID = uuid.New()
		}, code: codes.PermissionDenied},
		{name: "external app", token: "active-first-party-session", user: owner, change: func(action *ecosystem.ActionDispatch) {
			action.SourceAppID = "other"
		}, code: codes.PermissionDenied},
		{name: "automation has no notification", token: "active-first-party-session", user: owner, change: func(action *ecosystem.ActionDispatch) {
			action.NotificationID = uuid.Nil
		}, code: codes.PermissionDenied},
		{name: "missing request id", token: "active-first-party-session", user: owner, change: func(action *ecosystem.ActionDispatch) {
			action.PayloadJSON = `{}`
		}, code: codes.InvalidArgument},
		{name: "review already complete", token: "active-first-party-session", user: owner, err: web.ErrConflict, code: codes.FailedPrecondition, review: "approve"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &reviewBackendStub{user: test.user, err: test.err}
			action := valid
			if test.change != nil {
				test.change(&action)
			}
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+test.token))
			err := registrationReviewDispatcher(backend)(ctx, action)
			if status.Code(err) != test.code {
				t.Fatalf("status = %v, want %v", err, test.code)
			}
			wantCall := ""
			if test.review != "" {
				wantCall = fmt.Sprint(test.review, " ", ownerID, " ", requestID)
			}
			if backend.call != wantCall {
				t.Fatalf("review call = %q, want %q", backend.call, wantCall)
			}
		})
	}
}
