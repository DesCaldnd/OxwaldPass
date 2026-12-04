package auth

import (
	"context"
	"errors"
	"time"

	oxwaldauth "github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// PassportLookup resolves the identity fields required to issue an OfflinePassport.
type PassportLookup interface {
	ResolvePassportInput(ctx context.Context, userID, deviceID, appID string) (PassportInput, error)
}

// GRPCService implements oxwald.id.v1.AuthServiceServer.
type GRPCService struct {
	idv1.UnimplementedAuthServiceServer

	qr             *QRManager
	passports      *PassportManager
	passportLookup PassportLookup
	revocations    *RevocationHub
}

// NewGRPCService creates an idv1.AuthServiceServer backed by the provided managers.
func NewGRPCService(qr *QRManager, passports *PassportManager, lookup PassportLookup, revocations *RevocationHub) *GRPCService {
	return &GRPCService{
		qr:             qr,
		passports:      passports,
		passportLookup: lookup,
		revocations:    revocations,
	}
}

// StartQrLogin creates a new QR login challenge with number matching.
func (s *GRPCService) StartQrLogin(ctx context.Context, req *idv1.StartQrLoginRequest) (*idv1.StartQrLoginResponse, error) {
	if s.qr == nil {
		return nil, status.Error(codes.Unimplemented, "qr login not configured")
	}
	resp, err := s.qr.Start(ctx, req)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return resp, nil
}

// PollQrLogin streams QrLoginStatus updates until the challenge is approved, denied, expired, or cancelled.
func (s *GRPCService) PollQrLogin(req *idv1.PollQrLoginRequest, stream grpc.ServerStreamingServer[idv1.PollQrLoginResponse]) error {
	if s.qr == nil {
		return status.Error(codes.Unimplemented, "qr login not configured")
	}
	challengeID, err := uuid.Parse(req.GetChallengeId())
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid challenge_id")
	}

	updates, unsub := s.qr.SubscribeStatus(challengeID)
	defer unsub()

	initial, expiresAt, err := s.qr.GetStatus(stream.Context(), challengeID)
	if err != nil {
		if errors.Is(err, ErrQRChallengeNotFound) {
			return status.Error(codes.NotFound, "qr challenge not found")
		}
		return status.Errorf(codes.Internal, "%v", err)
	}
	if err := stream.Send(&idv1.PollQrLoginResponse{Status: initial}); err != nil {
		return err
	}
	if isTerminalQRState(initial.GetState()) {
		return nil
	}

	wait := time.Until(expiresAt)
	if wait < 0 {
		wait = 0
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-timer.C:
			return stream.Send(&idv1.PollQrLoginResponse{
				Status: &idv1.QrLoginStatus{
					ChallengeId: challengeID.String(),
					State:       idv1.QrLoginState_QR_LOGIN_STATE_EXPIRED,
					UpdatedAt:   timestamppb.Now(),
				},
			})
		case st, ok := <-updates:
			if !ok {
				return nil
			}
			if err := stream.Send(&idv1.PollQrLoginResponse{Status: st}); err != nil {
				return err
			}
			if isTerminalQRState(st.GetState()) {
				return nil
			}
		}
	}
}

// ApproveQrLogin verifies the approver device Ed25519 signature and number match, then resolves the challenge.
func (s *GRPCService) ApproveQrLogin(ctx context.Context, req *idv1.ApproveQrLoginRequest) (*idv1.ApproveQrLoginResponse, error) {
	if s.qr == nil {
		return nil, status.Error(codes.Unimplemented, "qr login not configured")
	}
	resp, err := s.qr.Approve(ctx, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrQRChallengeNotFound), errors.Is(err, ErrDeviceNotFound):
			return nil, status.Errorf(codes.NotFound, "%v", err)
		case errors.Is(err, ErrInvalidSignature):
			return nil, status.Errorf(codes.PermissionDenied, "%v", err)
		case errors.Is(err, ErrQRChallengeExpired), errors.Is(err, ErrQRChallengeResolved):
			return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
		case errors.Is(err, ErrQRNumberMismatch):
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		default:
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
	}
	return resp, nil
}

// IssueOfflinePassport issues a 30-day Ed25519-signed OfflinePassport for the authenticated user and device.
func (s *GRPCService) IssueOfflinePassport(ctx context.Context, req *idv1.IssueOfflinePassportRequest) (*idv1.IssueOfflinePassportResponse, error) {
	if s.passports == nil {
		return nil, status.Error(codes.Unimplemented, "offline passport not configured")
	}
	principal, ok := oxwaldauth.FromContext(ctx)
	if !ok || principal == nil || principal.UserID == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}

	deviceID := req.GetDeviceId()
	if deviceID == "" {
		deviceID = principal.DeviceID
	}
	appID := req.GetAppId()
	if appID == "" {
		appID = principal.AppID
	}
	if deviceID == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	var input PassportInput
	if s.passportLookup != nil {
		var err error
		input, err = s.passportLookup.ResolvePassportInput(ctx, principal.UserID, deviceID, appID)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "resolve passport input: %v", err)
		}
	} else {
		teamIDs := make([]string, 0, len(principal.Teams))
		for id := range principal.Teams {
			teamIDs = append(teamIDs, id)
		}
		tier := idv1.AppTier_APP_TIER_EXTERNAL
		if principal.AppTier == oxwaldauth.TierEcosystem {
			tier = idv1.AppTier_APP_TIER_ECOSYSTEM
		}
		input = PassportInput{
			UserID:   principal.UserID,
			DeviceID: deviceID,
			Email:    principal.Email,
			FamilyID: principal.FamilyID,
			TeamIDs:  teamIDs,
			AppTier:  tier,
			Scopes:   principal.Scopes,
		}
	}

	passport, err := s.passports.Issue(input)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "issue offline passport: %v", err)
	}
	return &idv1.IssueOfflinePassportResponse{Passport: passport}, nil
}

// SubscribeRevocations streams real-time RevocationEvents from the RevocationHub.
func (s *GRPCService) SubscribeRevocations(req *idv1.SubscribeRevocationsRequest, stream grpc.ServerStreamingServer[idv1.SubscribeRevocationsResponse]) error {
	if s.revocations == nil {
		return status.Error(codes.Unimplemented, "revocations not configured")
	}
	principal, ok := oxwaldauth.FromContext(stream.Context())
	if !ok || principal == nil || principal.UserID == "" {
		return status.Error(codes.Unauthenticated, "authentication required")
	}

	var since *time.Time
	if req != nil && req.GetSince() != nil {
		t := req.GetSince().AsTime()
		since = &t
	}

	ch, unsub := s.revocations.Subscribe(stream.Context(), since)
	defer unsub()

	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if ev.GetUserId() != principal.UserID {
				continue
			}
			if err := stream.Send(&idv1.SubscribeRevocationsResponse{Event: ev}); err != nil {
				return err
			}
		}
	}
}

func isTerminalQRState(state idv1.QrLoginState) bool {
	switch state {
	case idv1.QrLoginState_QR_LOGIN_STATE_APPROVED,
		idv1.QrLoginState_QR_LOGIN_STATE_DENIED,
		idv1.QrLoginState_QR_LOGIN_STATE_EXPIRED:
		return true
	default:
		return false
	}
}
