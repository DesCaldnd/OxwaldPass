package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// DefaultFallbackTimeout is the wait window before escalating an unacked critical
	// security notification to notify-bot.
	DefaultFallbackTimeout = 30 * time.Second
)

// ActionDispatch describes an action triggered from an interactive notification button
// or an automation rule.
type ActionDispatch struct {
	NotificationID uuid.UUID
	UserID         uuid.UUID
	SourceAppID    string
	TargetAppID    string
	ActionID       string
	PayloadJSON    string
	DeepLink       string
}

// ActionDispatcher is an optional hook invoked when an interactive notification action
// or automation rule action is executed.
type ActionDispatcher func(ctx context.Context, dispatch ActionDispatch) error

// NtfyClient publishes lightweight wake-up pings to a self-hosted ntfy server.
type NtfyClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewNtfyClient creates a client targeting the self-hosted ntfy base URL.
func NewNtfyClient(baseURL string, httpClient *http.Client) *NtfyClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &NtfyClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: httpClient,
	}
}

// WakeUp publishes a lightweight wake-up notification to topic without leaking sensitive body data.
func (c *NtfyClient) WakeUp(ctx context.Context, topic string, rec NotificationRecord) error {
	if c == nil || c.baseURL == "" || strings.TrimSpace(topic) == "" {
		return nil
	}
	payload, err := json.Marshal(struct {
		Type           string `json:"type"`
		NotificationID string `json:"notification_id"`
		AppID          string `json:"app_id"`
		Priority       string `json:"priority"`
	}{
		Type:           "oxwald_wakeup",
		NotificationID: rec.ID.String(),
		AppID:          rec.AppID,
		Priority:       rec.Priority,
	})
	if err != nil {
		return err
	}

	return c.publish(ctx, topic, payload, rec.Priority, false)
}

func (c *NtfyClient) publish(ctx context.Context, topic string, payload []byte, priority string, unifiedPush bool) error {
	if c.baseURL == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/"+strings.TrimLeft(topic, "/"), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Title", "OxwaldPass Sync")
	if unifiedPush {
		req.Header.Set("X-UnifiedPush", "1")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Encoding", "aes128gcm")
	}
	if priority == "CRITICAL" {
		req.Header.Set("Priority", "urgent")
	} else if priority == "HIGH" {
		req.Header.Set("Priority", "high")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("ecosystem: ntfy wakeup: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ecosystem: ntfy returned status %d", resp.StatusCode)
	}
	return nil
}

// NotifyBotFallback escalates unacknowledged critical security notifications to NOTIFY_BOT_URL
// if not acked within timeout (default 30s).
type NotifyBotFallback struct {
	botURL     string
	timeout    time.Duration
	httpClient *http.Client

	mu      sync.Mutex
	pending map[uuid.UUID]*time.Timer
	closed  bool
}

// NewNotifyBotFallback constructs a fallback escalation manager targeting botURL.
func NewNotifyBotFallback(botURL string, timeout time.Duration, httpClient *http.Client) *NotifyBotFallback {
	if timeout <= 0 {
		timeout = DefaultFallbackTimeout
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &NotifyBotFallback{
		botURL:     strings.TrimRight(strings.TrimSpace(botURL), "/"),
		timeout:    timeout,
		httpClient: httpClient,
		pending:    make(map[uuid.UUID]*time.Timer),
	}
}

// Schedule arms a fallback timer for a critical notification. If Ack(rec.ID) is not called
// before timeout (and checkStillUnread returns true), it POSTs to NOTIFY_BOT_URL.
func (f *NotifyBotFallback) Schedule(rec NotificationRecord, checkStillUnread func(context.Context) bool) {
	if f == nil || f.botURL == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	if existing, ok := f.pending[rec.ID]; ok {
		existing.Stop()
	}
	f.pending[rec.ID] = time.AfterFunc(f.timeout, func() {
		f.mu.Lock()
		delete(f.pending, rec.ID)
		closed := f.closed
		f.mu.Unlock()
		if closed {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if checkStillUnread != nil && !checkStillUnread(ctx) {
			return
		}
		_ = f.sendFallback(ctx, rec)
	})
}

// Ack cancels a pending fallback timer for notificationID.
func (f *NotifyBotFallback) Ack(notificationID uuid.UUID) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if t, ok := f.pending[notificationID]; ok {
		t.Stop()
		delete(f.pending, notificationID)
	}
}

// Close cancels all pending fallback timers.
func (f *NotifyBotFallback) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for id, t := range f.pending {
		t.Stop()
		delete(f.pending, id)
	}
}

func (f *NotifyBotFallback) sendFallback(ctx context.Context, rec NotificationRecord) error {
	body, err := json.Marshal(struct {
		NotificationID string `json:"notification_id"`
		UserID         string `json:"user_id"`
		AppID          string `json:"app_id"`
		Title          string `json:"title"`
		Body           string `json:"body"`
		Priority       string `json:"priority"`
	}{
		NotificationID: rec.ID.String(),
		UserID:         rec.UserID.String(),
		AppID:          rec.AppID,
		Title:          rec.Title,
		Body:           rec.Body,
		Priority:       rec.Priority,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.botURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ecosystem: notify-bot returned status %d", resp.StatusCode)
	}
	return nil
}

type notificationSubscriber struct {
	caller    Caller
	appFilter map[string]struct{}
	ch        chan *ecosystemv1.Notification
}

func (s *notificationSubscriber) allows(notice *ecosystemv1.Notification) bool {
	if len(s.appFilter) > 0 {
		if _, ok := s.appFilter[notice.AppId]; !ok {
			return false
		}
	}
	for _, button := range notice.ActionButtons {
		if IsRegistrationReviewAction(button.GetActionId()) {
			return s.caller.IsOwner && s.caller.AppID == notice.AppId
		}
	}
	return true
}

// NotifyService implements ecosystemv1.NotifyServiceServer.
type NotifyService struct {
	ecosystemv1.UnimplementedNotifyServiceServer

	store         NotifyStore
	ntfy          *NtfyClient
	fallback      *NotifyBotFallback
	dispatcher    ActionDispatcher
	extractCaller CallerExtractor

	subMu sync.RWMutex
	subs  map[uuid.UUID]map[*notificationSubscriber]struct{}
}

// NotifyOption configures NotifyService.
type NotifyOption func(*NotifyService)

// WithNotifyCallerExtractor overrides how caller identity is extracted from context.
func WithNotifyCallerExtractor(fn CallerExtractor) NotifyOption {
	return func(s *NotifyService) {
		if fn != nil {
			s.extractCaller = fn
		}
	}
}

// WithNtfyClient attaches a self-hosted ntfy wake-up client.
func WithNtfyClient(client *NtfyClient) NotifyOption {
	return func(s *NotifyService) {
		s.ntfy = client
	}
}

// WithNotifyBotFallback attaches the critical notification fallback escalator.
func WithNotifyBotFallback(fb *NotifyBotFallback) NotifyOption {
	return func(s *NotifyService) {
		s.fallback = fb
	}
}

// WithNotifyActionDispatcher attaches a handler for interactive notification actions.
func WithNotifyActionDispatcher(fn ActionDispatcher) NotifyOption {
	return func(s *NotifyService) {
		s.dispatcher = fn
	}
}

// NewNotifyService constructs a NotifyServiceServer.
func NewNotifyService(store NotifyStore, opts ...NotifyOption) *NotifyService {
	s := &NotifyService{
		store:         store,
		extractCaller: defaultCallerExtractor,
		subs:          make(map[uuid.UUID]map[*notificationSubscriber]struct{}),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// PushNotification implements ecosystemv1.NotifyServiceServer.
func (s *NotifyService) PushNotification(ctx context.Context, req *ecosystemv1.PushNotificationRequest) (*ecosystemv1.PushNotificationResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, status.Error(codes.InvalidArgument, "title is required")
	}
	if strings.HasPrefix(strings.TrimSpace(req.CollapseKey), "app-release:") {
		return nil, status.Error(codes.PermissionDenied, "release notifications are server-issued")
	}

	targetUserID := caller.UserID
	if rawUID := strings.TrimSpace(req.UserId); rawUID != "" {
		parsed, err := uuid.Parse(rawUID)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid user_id: %v", err)
		}
		targetUserID = parsed
	}
	appID := strings.TrimSpace(req.AppId)
	if appID == "" {
		appID = caller.AppID
	}
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}

	buttons := make([]ActionButtonRecord, 0, len(req.ActionButtons))
	for _, b := range req.ActionButtons {
		if b == nil {
			continue
		}
		if IsRegistrationReviewAction(strings.TrimSpace(b.ActionId)) {
			return nil, status.Error(codes.PermissionDenied, "registration review actions are server-issued")
		}
		buttons = append(buttons, ActionButtonRecord{
			ID:          b.Id,
			Label:       b.Label,
			TargetAppID: b.TargetAppId,
			ActionID:    b.ActionId,
			PayloadJSON: b.PayloadJson,
			DeepLink:    b.DeepLink,
		})
	}

	return s.publishNotification(ctx, NotificationRecord{
		UserID:      targetUserID,
		AppID:       appID,
		Title:       title,
		Body:        req.Body,
		Priority:    protoPriorityToDB(req.Priority),
		Actions:     buttons,
		DeepLink:    req.DeepLink,
		CollapseKey: req.CollapseKey,
	})
}

func (s *NotifyService) publishNotification(ctx context.Context, rec NotificationRecord) (*ecosystemv1.PushNotificationResponse, error) {
	now := time.Now().UTC()
	rec.ID = db.NewUUIDv7()
	rec.DeliveredAt = &now
	saved, err := s.store.CreateNotification(ctx, rec)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "create notification: %v", err)
	}

	s.DeliverStoredNotification(ctx, saved)
	return &ecosystemv1.PushNotificationResponse{Notification: notificationToProto(saved)}, nil
}

// DeliverStoredNotification wakes clients for a committed notification. It
// leaves the inbox row untouched so reconnecting clients can retrieve it once.
func (s *NotifyService) DeliverStoredNotification(ctx context.Context, saved NotificationRecord) {
	s.broadcast(saved.UserID, notificationToProto(saved))

	// Publish lightweight wake-up to self-hosted ntfy.
	if s.ntfy != nil {
		topics, _ := s.store.ListUserNtfyTopics(ctx, saved.UserID)
		if len(topics) == 0 {
			topics = []string{"oxwald-user-" + saved.UserID.String()}
		}
		for _, topic := range topics {
			_ = s.ntfy.WakeUp(ctx, topic, saved)
		}
	}

	// Arm notify-bot fallback for critical/urgent security notifications.
	if s.fallback != nil && saved.Priority == "CRITICAL" {
		s.fallback.Schedule(saved, func(checkCtx context.Context) bool {
			current, err := s.store.GetNotification(checkCtx, saved.UserID, saved.ID)
			if err != nil {
				return true
			}
			return current.ReadAt == nil
		})
	}

}

// SubscribeNotifications implements ecosystemv1.NotifyServiceServer (server-streaming).
func (s *NotifyService) SubscribeNotifications(req *ecosystemv1.SubscribeNotificationsRequest, stream grpc.ServerStreamingServer[ecosystemv1.SubscribeNotificationsResponse]) error {
	ctx := stream.Context()
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return err
	}
	if req == nil {
		req = &ecosystemv1.SubscribeNotificationsRequest{}
	}

	// Register live subscriber before replaying historical notifications to avoid gaps.
	sub := &notificationSubscriber{
		caller:    caller,
		appFilter: make(map[string]struct{}, len(req.AppIds)),
		ch:        make(chan *ecosystemv1.Notification, 64),
	}
	for _, a := range req.AppIds {
		if a = strings.TrimSpace(a); a != "" {
			sub.appFilter[a] = struct{}{}
		}
	}
	s.addSubscriber(caller.UserID, sub)
	defer s.removeSubscriber(caller.UserID, sub)

	seen := make(map[string]struct{})
	if req.Since != nil && req.Since.IsValid() {
		history, err := s.store.ListNotificationsSince(ctx, caller.UserID, req.Since.AsTime().UTC(), req.AppIds)
		if err != nil {
			return status.Errorf(codes.Internal, "replay notifications: %v", err)
		}
		for _, rec := range history {
			p := notificationToProto(rec)
			if !sub.allows(p) {
				continue
			}
			seen[p.NotificationId] = struct{}{}
			if err := stream.Send(&ecosystemv1.SubscribeNotificationsResponse{Notification: p}); err != nil {
				return err
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case notif := <-sub.ch:
			if notif == nil {
				return nil
			}
			if _, dup := seen[notif.NotificationId]; dup {
				continue
			}
			if err := stream.Send(&ecosystemv1.SubscribeNotificationsResponse{Notification: notif}); err != nil {
				return err
			}
		}
	}
}

// MarkRead implements ecosystemv1.NotifyServiceServer.
func (s *NotifyService) MarkRead(ctx context.Context, req *ecosystemv1.MarkReadRequest) (*ecosystemv1.MarkReadResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || len(req.NotificationIds) == 0 {
		return &ecosystemv1.MarkReadResponse{MarkedCount: 0}, nil
	}

	ids := make([]uuid.UUID, 0, len(req.NotificationIds))
	for _, raw := range req.NotificationIds {
		id, err := uuid.Parse(strings.TrimSpace(raw))
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid notification_id %q", raw)
		}
		ids = append(ids, id)
	}

	count, err := s.store.MarkNotificationsRead(ctx, caller.UserID, ids)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "mark read: %v", err)
	}
	for _, id := range ids {
		s.fallback.Ack(id)
	}
	return &ecosystemv1.MarkReadResponse{MarkedCount: count}, nil
}

// ExecuteNotificationAction implements ecosystemv1.NotifyServiceServer.
func (s *NotifyService) ExecuteNotificationAction(ctx context.Context, req *ecosystemv1.ExecuteNotificationActionRequest) (*ecosystemv1.ExecuteNotificationActionResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	notifID, err := uuid.Parse(strings.TrimSpace(req.NotificationId))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid notification_id")
	}
	buttonID := strings.TrimSpace(req.ButtonId)
	if buttonID == "" {
		return nil, status.Error(codes.InvalidArgument, "button_id is required")
	}

	rec, err := s.store.GetNotification(ctx, caller.UserID, notifID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Error(codes.NotFound, "notification not found")
		}
		return nil, status.Errorf(codes.Internal, "get notification: %v", err)
	}

	var matched *ActionButtonRecord
	for i := range rec.Actions {
		if rec.Actions[i].ID == buttonID {
			matched = &rec.Actions[i]
			break
		}
	}
	if matched == nil {
		return nil, status.Errorf(codes.NotFound, "action button %q not found", buttonID)
	}

	if s.dispatcher != nil {
		if err := s.dispatcher(ctx, ActionDispatch{
			NotificationID: notifID,
			UserID:         caller.UserID,
			SourceAppID:    rec.AppID,
			TargetAppID:    matched.TargetAppID,
			ActionID:       matched.ActionID,
			PayloadJSON:    matched.PayloadJSON,
			DeepLink:       matched.DeepLink,
		}); err != nil {
			if _, ok := status.FromError(err); ok {
				return nil, err
			}
			return nil, status.Errorf(codes.Internal, "dispatch notification action: %v", err)
		}
	}

	// Acknowledge only after the action succeeds.
	_, _ = s.store.MarkNotificationsRead(ctx, caller.UserID, []uuid.UUID{notifID})
	s.fallback.Ack(notifID)

	return &ecosystemv1.ExecuteNotificationActionResponse{
		Dispatched:  true,
		TargetAppId: matched.TargetAppID,
		ActionId:    matched.ActionID,
	}, nil
}

func (s *NotifyService) addSubscriber(userID uuid.UUID, sub *notificationSubscriber) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.subs[userID] == nil {
		s.subs[userID] = make(map[*notificationSubscriber]struct{})
	}
	s.subs[userID][sub] = struct{}{}
}

func (s *NotifyService) removeSubscriber(userID uuid.UUID, sub *notificationSubscriber) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if m, ok := s.subs[userID]; ok {
		delete(m, sub)
		if len(m) == 0 {
			delete(s.subs, userID)
		}
	}
}

func (s *NotifyService) broadcast(userID uuid.UUID, notif *ecosystemv1.Notification) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for sub := range s.subs[userID] {
		if !sub.allows(notif) {
			continue
		}
		select {
		case sub.ch <- notif:
		default:
		}
	}
}

func notificationToProto(rec NotificationRecord) *ecosystemv1.Notification {
	buttons := make([]*ecosystemv1.NotificationActionButton, 0, len(rec.Actions))
	for _, b := range rec.Actions {
		buttons = append(buttons, &ecosystemv1.NotificationActionButton{
			Id:          b.ID,
			Label:       b.Label,
			TargetAppId: b.TargetAppID,
			ActionId:    b.ActionID,
			PayloadJson: b.PayloadJSON,
			DeepLink:    b.DeepLink,
		})
	}
	p := &ecosystemv1.Notification{
		NotificationId: rec.ID.String(),
		UserId:         rec.UserID.String(),
		AppId:          rec.AppID,
		Title:          rec.Title,
		Body:           rec.Body,
		Priority:       dbPriorityToProto(rec.Priority),
		ActionButtons:  buttons,
		CollapseKey:    rec.CollapseKey,
		DeepLink:       rec.DeepLink,
		Read:           rec.ReadAt != nil,
		CreatedAt:      timestamppb.New(rec.CreatedAt.UTC()),
	}
	if rec.ReadAt != nil {
		p.ReadAt = timestamppb.New(rec.ReadAt.UTC())
	}
	return p
}
