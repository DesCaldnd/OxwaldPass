package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/registration"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (a *webAdapter) notifyRegistrationOwners(ctx context.Context, request registration.AccessRequest) {
	if a.registrationNotify == nil {
		return
	}
	// The application has already committed. Allow delivery to finish even if
	// the registering browser disconnects before receiving the result.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	rows, err := a.pool.Query(ctx, `SELECT id FROM users WHERE is_owner AND disabled_at IS NULL`)
	if err != nil {
		slog.Warn("select registration notification recipients", "error", err)
		return
	}
	owners, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		slog.Warn("read registration notification recipients", "error", err)
		return
	}
	for _, owner := range owners {
		if err := a.registrationNotify.NotifyRegistrationOwner(ctx, owner, request.ID, builtinPassAppID, request.Username); err != nil {
			slog.Warn("publish registration notification", "error", err)
		}
	}
}

type registrationReviewBackend interface {
	AuthenticateToken(context.Context, string) (*web.User, string, error)
	ApproveAccessRequest(context.Context, string, string) error
	RejectAccessRequest(context.Context, string, string) error
}

func registrationReviewDispatcher(backend registrationReviewBackend) ecosystem.ActionDispatcher {
	return func(ctx context.Context, action ecosystem.ActionDispatch) error {
		if !ecosystem.IsRegistrationReviewAction(action.ActionID) {
			return nil
		}
		if action.NotificationID == uuid.Nil || action.SourceAppID != builtinPassAppID || action.TargetAppID != builtinPassAppID {
			return status.Error(codes.PermissionDenied, "registration review requires a server notification")
		}
		user, _, err := backend.AuthenticateToken(ctx, extractBearerFromGRPCMetadata(ctx))
		if err != nil || user == nil {
			return status.Error(codes.Unauthenticated, "active OxwaldPass session required")
		}
		if !user.IsOwner || user.ID != action.UserID.String() {
			return status.Error(codes.PermissionDenied, "owner access required")
		}
		var payload ecosystem.RegistrationReviewPayload
		if err := json.Unmarshal([]byte(action.PayloadJSON), &payload); err != nil || payload.RequestID == uuid.Nil {
			return status.Error(codes.InvalidArgument, "invalid registration review payload")
		}
		review := backend.RejectAccessRequest
		if action.ActionID == ecosystem.RegistrationApproveAction {
			review = backend.ApproveAccessRequest
		}
		err = review(ctx, user.ID, payload.RequestID.String())
		switch {
		case err == nil:
			return nil
		case errors.Is(err, web.ErrNotFound):
			return status.Error(codes.NotFound, "registration request is no longer pending")
		case errors.Is(err, web.ErrConflict):
			return status.Error(codes.FailedPrecondition, "registration request is no longer pending")
		default:
			slog.Warn("review registration request", "error", err)
			return status.Error(codes.Internal, "registration review failed")
		}
	}
}
