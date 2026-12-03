package ecosystem

import (
	"context"
	"strings"
	"time"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const DefaultActivityCardTTL = 2 * time.Hour

// ActivityService implements ecosystemv1.ActivityServiceServer.
type ActivityService struct {
	ecosystemv1.UnimplementedActivityServiceServer

	store         ActivityStore
	extractCaller CallerExtractor
	now           func() time.Time
}

// ActivityOption configures ActivityService.
type ActivityOption func(*ActivityService)

// WithActivityCallerExtractor overrides how caller identity is extracted from context.
func WithActivityCallerExtractor(fn CallerExtractor) ActivityOption {
	return func(s *ActivityService) {
		if fn != nil {
			s.extractCaller = fn
		}
	}
}

// WithActivityClock overrides the service clock (useful for tests).
func WithActivityClock(fn func() time.Time) ActivityOption {
	return func(s *ActivityService) {
		if fn != nil {
			s.now = fn
		}
	}
}

// NewActivityService constructs an ActivityServiceServer.
func NewActivityService(store ActivityStore, opts ...ActivityOption) *ActivityService {
	s := &ActivityService{
		store:         store,
		extractCaller: defaultCallerExtractor,
		now:           func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// UpsertActivityCard implements ecosystemv1.ActivityServiceServer.
func (s *ActivityService) UpsertActivityCard(ctx context.Context, req *ecosystemv1.UpsertActivityCardRequest) (*ecosystemv1.UpsertActivityCardResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || req.Card == nil {
		return nil, status.Error(codes.InvalidArgument, "card is required")
	}

	title := strings.TrimSpace(req.Card.Title)
	if title == "" {
		return nil, status.Error(codes.InvalidArgument, "card title is required")
	}

	appID := strings.TrimSpace(req.Card.AppId)
	if appID == "" {
		appID = caller.AppID
	}
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}

	deviceID := caller.DeviceID
	if rawDev := strings.TrimSpace(req.Card.DeviceId); rawDev != "" {
		parsed, err := uuid.Parse(rawDev)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid device_id: %v", err)
		}
		deviceID = parsed
	}
	if deviceID == uuid.Nil {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	progress := req.Card.Progress
	if progress < 0 {
		progress = 0
	} else if progress > 1 {
		progress = 1
	}

	now := s.now()
	expiresAt := now.Add(DefaultActivityCardTTL)
	if req.Card.ExpiresAt != nil && req.Card.ExpiresAt.IsValid() {
		expiresAt = req.Card.ExpiresAt.AsTime().UTC()
	}

	saved, err := s.store.UpsertActivityCard(ctx, ActivityCardRecord{
		UserID:       caller.UserID,
		AppID:        appID,
		DeviceID:     deviceID,
		Title:        title,
		Subtitle:     req.Card.Subtitle,
		Progress:     progress,
		DeepLink:     req.Card.DeepLink,
		ThumbnailURL: req.Card.ThumbnailUrl,
		ExpiresAt:    expiresAt,
		UpdatedAt:    now,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "upsert activity card: %v", err)
	}

	return &ecosystemv1.UpsertActivityCardResponse{
		Card: activityCardToProto(saved),
	}, nil
}

// ClearActivityCard implements ecosystemv1.ActivityServiceServer.
func (s *ActivityService) ClearActivityCard(ctx context.Context, req *ecosystemv1.ClearActivityCardRequest) (*ecosystemv1.ClearActivityCardResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	appID := strings.TrimSpace(req.AppId)
	if appID == "" {
		appID = caller.AppID
	}
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}

	deviceID := caller.DeviceID
	if rawCardID := strings.TrimSpace(req.CardId); rawCardID != "" {
		// CardId encodes "<app_id>:<device_id>" or a raw device UUID.
		candidate := rawCardID
		if idx := strings.LastIndex(rawCardID, ":"); idx >= 0 {
			candidate = rawCardID[idx+1:]
		}
		if parsed, err := uuid.Parse(candidate); err == nil {
			deviceID = parsed
		}
	}

	cleared, err := s.store.ClearActivityCard(ctx, caller.UserID, appID, deviceID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "clear activity card: %v", err)
	}
	return &ecosystemv1.ClearActivityCardResponse{Cleared: cleared}, nil
}

// ListActiveCards implements ecosystemv1.ActivityServiceServer.
func (s *ActivityService) ListActiveCards(ctx context.Context, req *ecosystemv1.ListActiveCardsRequest) (*ecosystemv1.ListActiveCardsResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		req = &ecosystemv1.ListActiveCardsRequest{}
	}

	cards, err := s.store.ListActiveCards(ctx, caller.UserID, strings.TrimSpace(req.AppId), s.now())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list active cards: %v", err)
	}

	out := make([]*ecosystemv1.ActivityCard, 0, len(cards))
	for _, c := range cards {
		out = append(out, activityCardToProto(c))
	}
	return &ecosystemv1.ListActiveCardsResponse{Cards: out}, nil
}

func activityCardToProto(c ActivityCardRecord) *ecosystemv1.ActivityCard {
	return &ecosystemv1.ActivityCard{
		CardId:       c.AppID + ":" + c.DeviceID.String(),
		AppId:        c.AppID,
		DeviceId:     c.DeviceID.String(),
		Title:        c.Title,
		Subtitle:     c.Subtitle,
		Progress:     c.Progress,
		DeepLink:     c.DeepLink,
		ThumbnailUrl: c.ThumbnailURL,
		UpdatedAt:    timestamppb.New(c.UpdatedAt.UTC()),
		ExpiresAt:    timestamppb.New(c.ExpiresAt.UTC()),
	}
}
