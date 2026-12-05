package ecosystem

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type cardKey struct {
	userID   uuid.UUID
	appID    string
	deviceID uuid.UUID
}

// memEcoStore implements NotifyStore, ActivityStore, and ActionStore in memory.
type memEcoStore struct {
	mu                       sync.Mutex
	notifications            map[uuid.UUID]NotificationRecord
	ntfyTopics               map[uuid.UUID][]string
	releasePushSubscriptions map[uuid.UUID][]ReleasePushSubscription
	cards                    map[cardKey]ActivityCardRecord
	rules                    map[uuid.UUID]AutomationRuleRecord
	manifests                []AppManifestRecord
}

func newMemEcoStore() *memEcoStore {
	return &memEcoStore{
		notifications:            make(map[uuid.UUID]NotificationRecord),
		ntfyTopics:               make(map[uuid.UUID][]string),
		releasePushSubscriptions: make(map[uuid.UUID][]ReleasePushSubscription),
		cards:                    make(map[cardKey]ActivityCardRecord),
		rules:                    make(map[uuid.UUID]AutomationRuleRecord),
	}
}

func (m *memEcoStore) CreateNotification(_ context.Context, rec NotificationRecord) (NotificationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.CreatedAt = time.Now().UTC()
	m.notifications[rec.ID] = rec
	return rec, nil
}

func (m *memEcoStore) GetNotification(_ context.Context, userID, notificationID uuid.UUID) (NotificationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.notifications[notificationID]
	if !ok || n.UserID != userID {
		return NotificationRecord{}, ErrNotFound
	}
	return n, nil
}

func (m *memEcoStore) ListNotificationsSince(_ context.Context, userID uuid.UUID, since time.Time, appIDs []string) ([]NotificationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	appSet := make(map[string]struct{}, len(appIDs))
	for _, a := range appIDs {
		appSet[a] = struct{}{}
	}
	var out []NotificationRecord
	for _, n := range m.notifications {
		if n.UserID != userID || n.CreatedAt.Before(since) {
			continue
		}
		if len(appSet) > 0 {
			if _, ok := appSet[n.AppID]; !ok {
				continue
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *memEcoStore) MarkNotificationsRead(_ context.Context, userID uuid.UUID, ids []uuid.UUID) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var count uint32
	now := time.Now().UTC()
	for _, id := range ids {
		n, ok := m.notifications[id]
		if ok && n.UserID == userID && n.ReadAt == nil {
			t := now
			n.ReadAt = &t
			m.notifications[id] = n
			count++
		}
	}
	return count, nil
}

func (m *memEcoStore) ListUserNtfyTopics(_ context.Context, userID uuid.UUID) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.ntfyTopics[userID]...), nil
}

func (m *memEcoStore) ListUserReleasePushSubscriptions(_ context.Context, userID uuid.UUID, _ string) ([]ReleasePushSubscription, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ReleasePushSubscription(nil), m.releasePushSubscriptions[userID]...), nil
}

func (m *memEcoStore) ClearReleasePushSubscription(_ context.Context, subscription ReleasePushSubscription) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for userID, subs := range m.releasePushSubscriptions {
		for i, sub := range subs {
			if sub == subscription {
				m.releasePushSubscriptions[userID] = append(subs[:i], subs[i+1:]...)
				return nil
			}
		}
	}
	return nil
}

func (m *memEcoStore) UpsertActivityCard(_ context.Context, rec ActivityCardRecord) (ActivityCardRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cards[cardKey{rec.UserID, rec.AppID, rec.DeviceID}] = rec
	return rec, nil
}

func (m *memEcoStore) ClearActivityCard(_ context.Context, userID uuid.UUID, appID string, deviceID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var removed bool
	for k := range m.cards {
		if k.userID == userID && k.appID == appID && (deviceID == uuid.Nil || k.deviceID == deviceID) {
			delete(m.cards, k)
			removed = true
		}
	}
	return removed, nil
}

func (m *memEcoStore) ListActiveCards(_ context.Context, userID uuid.UUID, appID string, now time.Time) ([]ActivityCardRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ActivityCardRecord
	for _, c := range m.cards {
		if c.UserID != userID || !c.ExpiresAt.After(now) {
			continue
		}
		if appID != "" && c.AppID != appID {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

func (m *memEcoStore) ListEnabledRulesForEvent(_ context.Context, userID uuid.UUID, sourceAppID, eventType string) ([]AutomationRuleRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AutomationRuleRecord
	for _, r := range m.rules {
		if r.UserID == userID && r.SourceAppID == sourceAppID && r.EventType == eventType && r.Enabled {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memEcoStore) ListUserRules(_ context.Context, userID uuid.UUID, sourceAppID string) ([]AutomationRuleRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AutomationRuleRecord
	for _, r := range m.rules {
		if r.UserID != userID {
			continue
		}
		if sourceAppID != "" && r.SourceAppID != sourceAppID {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (m *memEcoStore) UpsertRule(_ context.Context, rec AutomationRuleRecord) (AutomationRuleRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	m.rules[rec.ID] = rec
	return rec, nil
}

func (m *memEcoStore) ListAppManifests(_ context.Context) ([]AppManifestRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AppManifestRecord(nil), m.manifests...), nil
}

type mockNotifyStream struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*ecosystemv1.SubscribeNotificationsResponse
	ch   chan *ecosystemv1.SubscribeNotificationsResponse
}

func (s *mockNotifyStream) Context() context.Context     { return s.ctx }
func (s *mockNotifyStream) SetHeader(metadata.MD) error  { return nil }
func (s *mockNotifyStream) SendHeader(metadata.MD) error { return nil }
func (s *mockNotifyStream) SetTrailer(metadata.MD)       {}
func (s *mockNotifyStream) Send(resp *ecosystemv1.SubscribeNotificationsResponse) error {
	s.mu.Lock()
	s.sent = append(s.sent, resp)
	s.mu.Unlock()
	if s.ch != nil {
		s.ch <- resp
	}
	return nil
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestNotifyNtfyWakeupStreamAndBotFallback(t *testing.T) {
	var ntfyHits atomic.Int32
	var lastNtfyPath atomic.Value
	ntfyClient := &http.Client{
		Transport: handlerRoundTripper{
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ntfyHits.Add(1)
				lastNtfyPath.Store(r.URL.Path)
				w.WriteHeader(http.StatusOK)
			}),
		},
	}

	botCh := make(chan map[string]any, 4)
	botClient := &http.Client{
		Transport: handlerRoundTripper{
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				botCh <- m
				w.WriteHeader(http.StatusOK)
			}),
		},
	}

	store := newMemEcoStore()
	userID := uuid.New()
	store.ntfyTopics[userID] = []string{"device-topic-1"}

	var dispatched []ActionDispatch
	fb := NewNotifyBotFallback("http://notify-bot.local/alert", 80*time.Millisecond, botClient)
	defer fb.Close()

	svc := NewNotifyService(
		store,
		WithNtfyClient(NewNtfyClient("http://ntfy.local", ntfyClient)),
		WithNotifyBotFallback(fb),
		WithNotifyActionDispatcher(func(_ context.Context, d ActionDispatch) error {
			dispatched = append(dispatched, d)
			return nil
		}),
	)

	ctx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-pass", Tier: TierEcosystem})

	// Start live subscriber stream
	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	stream := &mockNotifyStream{ctx: subCtx, ch: make(chan *ecosystemv1.SubscribeNotificationsResponse, 10)}
	go func() {
		_ = svc.SubscribeNotifications(&ecosystemv1.SubscribeNotificationsRequest{}, stream)
	}()
	time.Sleep(20 * time.Millisecond)

	// 1. Push CRITICAL notification and do NOT ack -> notify-bot fallback MUST fire!
	critResp, err := svc.PushNotification(ctx, &ecosystemv1.PushNotificationRequest{
		UserId:   userID.String(),
		AppId:    "oxwald-pass",
		Title:    "New login from unknown device",
		Body:     "Approve or revoke session",
		Priority: ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_URGENT,
	})
	if err != nil {
		t.Fatalf("PushNotification critical: %v", err)
	}

	// Verify live stream received it
	select {
	case msg := <-stream.ch:
		if msg.Notification.NotificationId != critResp.Notification.NotificationId {
			t.Fatalf("stream received wrong notification id: %s", msg.Notification.NotificationId)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("timed out waiting for live notification on stream")
	}

	// Verify ntfy wake-up hit device-topic-1
	if ntfyHits.Load() < 1 || lastNtfyPath.Load().(string) != "/device-topic-1" {
		t.Fatalf("expected ntfy wakeup on /device-topic-1, hits=%d path=%v", ntfyHits.Load(), lastNtfyPath.Load())
	}

	// Verify notify-bot fallback fired after ~80ms
	select {
	case botPayload := <-botCh:
		if botPayload["notification_id"] != critResp.Notification.NotificationId {
			t.Fatalf("notify-bot received wrong notification_id: %v", botPayload)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected notify-bot fallback HTTP POST for unacked critical notification")
	}

	// 2. Push CRITICAL notification WITH action button and execute action immediately -> fallback MUST NOT fire!
	ackResp, err := svc.PushNotification(ctx, &ecosystemv1.PushNotificationRequest{
		UserId:   userID.String(),
		AppId:    "oxwald-pass",
		Title:    "Confirm 2FA login",
		Priority: ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_URGENT,
		ActionButtons: []*ecosystemv1.NotificationActionButton{
			{
				Id:          "btn-approve",
				Label:       "Approve",
				TargetAppId: "oxwald-pass",
				ActionId:    "approve_login",
				PayloadJson: `{"challenge":"abc"}`,
			},
		},
	})
	if err != nil {
		t.Fatalf("PushNotification ack test: %v", err)
	}

	execResp, err := svc.ExecuteNotificationAction(ctx, &ecosystemv1.ExecuteNotificationActionRequest{
		NotificationId: ackResp.Notification.NotificationId,
		ButtonId:       "btn-approve",
	})
	if err != nil || !execResp.Dispatched || execResp.ActionId != "approve_login" {
		t.Fatalf("ExecuteNotificationAction failed: resp=%+v err=%v", execResp, err)
	}
	if len(dispatched) != 1 || dispatched[0].ActionID != "approve_login" {
		t.Fatalf("expected dispatcher to be called once, got %+v", dispatched)
	}

	// Ensure fallback does NOT fire after timeout since it was acked
	select {
	case unexpected := <-botCh:
		t.Fatalf("notify-bot fallback should NOT have fired for acked notification: %v", unexpected)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestActivityCardsLifecycle(t *testing.T) {
	store := newMemEcoStore()
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	svc := NewActivityService(store, WithActivityClock(func() time.Time { return now }))

	userID := uuid.New()
	dev1 := uuid.New()
	dev2 := uuid.New()
	ctx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-music", DeviceID: dev1, Tier: TierEcosystem})

	// Upsert active card on dev1
	upResp, err := svc.UpsertActivityCard(ctx, &ecosystemv1.UpsertActivityCardRequest{
		Card: &ecosystemv1.ActivityCard{
			Title:     "Listening to Synthwave",
			Subtitle:  "Track 4 of 12",
			Progress:  0.45,
			DeepLink:  "oxwald-music://track/4",
			ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		},
	})
	if err != nil || upResp.Card.Progress != 0.45 {
		t.Fatalf("UpsertActivityCard failed: resp=%+v err=%v", upResp, err)
	}

	// Upsert already-expired card on dev2
	_, err = svc.UpsertActivityCard(ctx, &ecosystemv1.UpsertActivityCardRequest{
		Card: &ecosystemv1.ActivityCard{
			DeviceId:  dev2.String(),
			Title:     "Old session",
			ExpiresAt: timestamppb.New(now.Add(-time.Minute)),
		},
	})
	if err != nil {
		t.Fatalf("UpsertActivityCard expired: %v", err)
	}

	// ListActiveCards should return only the non-expired card
	listResp, err := svc.ListActiveCards(ctx, &ecosystemv1.ListActiveCardsRequest{})
	if err != nil || len(listResp.Cards) != 1 || listResp.Cards[0].DeviceId != dev1.String() {
		t.Fatalf("expected 1 active card for dev1, got %+v (err=%v)", listResp, err)
	}

	// ClearActivityCard removes dev1 card
	clrResp, err := svc.ClearActivityCard(ctx, &ecosystemv1.ClearActivityCardRequest{
		AppId:  "oxwald-music",
		CardId: upResp.Card.CardId,
	})
	if err != nil || !clrResp.Cleared {
		t.Fatalf("ClearActivityCard failed: resp=%+v err=%v", clrResp, err)
	}

	listResp2, err := svc.ListActiveCards(ctx, &ecosystemv1.ListActiveCardsRequest{})
	if err != nil || len(listResp2.Cards) != 0 {
		t.Fatalf("expected 0 active cards after clear, got %d", len(listResp2.Cards))
	}
}

func TestActionAutomationRulesAndFileHandlerResolution(t *testing.T) {
	store := newMemEcoStore()
	notifySvc := NewNotifyService(store)

	var dispatches []ActionDispatch
	actionSvc := NewActionService(
		store,
		WithActionNotifyService(notifySvc),
		WithActionDispatcher(func(_ context.Context, d ActionDispatch) error {
			dispatches = append(dispatches, d)
			return nil
		}),
	)

	userID := uuid.New()
	ctx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-files", Tier: TierEcosystem})

	// Non-ECOSYSTEM tier rejected
	extCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "ext", Tier: "EXTERNAL"})
	if _, err := actionSvc.ListMyRules(extCtx, &ecosystemv1.ListMyRulesRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for EXTERNAL tier, got %v", err)
	}

	// Create 2 rules: one enabled matching filter, one disabled
	_, err := actionSvc.UpsertRule(ctx, &ecosystemv1.UpsertRuleRequest{
		Rule: &ecosystemv1.AutomationRule{
			Name:                "Auto-index PDFs",
			Enabled:             true,
			SourceAppId:         "oxwald-files",
			EventType:           "file.uploaded",
			FilterExpr:          "ext=pdf",
			TargetAppId:         "oxwald-notes",
			ActionId:            "import_pdf",
			PayloadTemplateJson: `{"file":"{{filename}}"}`,
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule 1: %v", err)
	}

	_, err = actionSvc.UpsertRule(ctx, &ecosystemv1.UpsertRuleRequest{
		Rule: &ecosystemv1.AutomationRule{
			Name:        "Disabled rule",
			Enabled:     false,
			SourceAppId: "oxwald-files",
			EventType:   "file.uploaded",
			TargetAppId: "oxwald-archive",
			ActionId:    "archive",
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule 2: %v", err)
	}

	rulesResp, err := actionSvc.ListMyRules(ctx, &ecosystemv1.ListMyRulesRequest{SourceAppId: "oxwald-files"})
	if err != nil || len(rulesResp.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d (err=%v)", len(rulesResp.Rules), err)
	}

	// Emit matching event -> 1 rule matched, action dispatched with rendered template, interactive notification created
	emitResp, err := actionSvc.EmitEvent(ctx, &ecosystemv1.EmitEventRequest{
		AppId:       "oxwald-files",
		EventType:   "file.uploaded",
		PayloadJson: `{"ext":"pdf","filename":"invoice.pdf"}`,
	})
	if err != nil || emitResp.MatchedRules != 1 || emitResp.EventId == "" {
		t.Fatalf("EmitEvent matching failed: resp=%+v err=%v", emitResp, err)
	}
	if len(dispatches) != 1 || dispatches[0].TargetAppID != "oxwald-notes" || dispatches[0].PayloadJSON != `{"file":"invoice.pdf"}` {
		t.Fatalf("unexpected dispatch: %+v", dispatches)
	}

	// Emit non-matching filter event -> 0 rules matched
	emitMiss, err := actionSvc.EmitEvent(ctx, &ecosystemv1.EmitEventRequest{
		AppId:       "oxwald-files",
		EventType:   "file.uploaded",
		PayloadJson: `{"ext":"png","filename":"photo.png"}`,
	})
	if err != nil || emitMiss.MatchedRules != 0 {
		t.Fatalf("expected 0 matched rules for png, got %+v (err=%v)", emitMiss, err)
	}

	// File Handler Resolution tests
	store.manifests = []AppManifestRecord{
		{
			AppID:          "oxwald-reader",
			Name:           "Oxwald Reader",
			AndroidPackage: "ru.oxwald.reader",
			URIScheme:      "oxwald-reader",
			FileHandlers: []FileHandlerSpec{
				{
					Extensions: []string{".pdf", ".epub"},
					MimeTypes:  []string{"application/pdf", "application/epub+zip"},
					ActionID:   "open_document",
					Label:      "Read Document",
				},
			},
		},
		{
			AppID:          "oxwald-gallery",
			Name:           "Oxwald Gallery",
			AndroidPackage: "ru.oxwald.gallery",
			URIScheme:      "oxwald-gallery",
			FileHandlers: []FileHandlerSpec{
				{
					Extensions: []string{"png", "jpg"},
					MimeTypes:  []string{"image/*"},
					ActionID:   "view_image",
					Label:      "View Image",
				},
			},
		},
		{
			AppID:          "oxwald-music",
			Name:           "Oxwald Music",
			AndroidPackage: "ru.oxwald.music",
			URIScheme:      "oxwald-music",
			FileHandlers: []FileHandlerSpec{
				{
					Extensions: []string{".flac", ".mp3"},
					MimeTypes:  []string{"audio/*"},
					ActionID:   "play_track",
					Label:      "Play Audio",
				},
			},
		},
	}

	// 1. Exact MIME + extension match
	pdfRes, err := actionSvc.ResolveFileHandler(ctx, &ecosystemv1.ResolveFileHandlerRequest{
		Filename: "report.pdf",
		MimeType: "application/pdf",
	})
	if err != nil || len(pdfRes.Handlers) != 1 || pdfRes.Handlers[0].AppId != "oxwald-reader" || pdfRes.Handlers[0].Priority != 90 {
		t.Fatalf("unexpected PDF handler resolution: %+v (err=%v)", pdfRes, err)
	}

	// 2. Wildcard MIME match (image/* -> image/webp without extension match)
	imgRes, err := actionSvc.ResolveFileHandler(ctx, &ecosystemv1.ResolveFileHandlerRequest{
		Filename: "photo.webp",
		MimeType: "image/webp",
	})
	if err != nil || len(imgRes.Handlers) != 1 || imgRes.Handlers[0].AppId != "oxwald-gallery" || imgRes.Handlers[0].Priority != 60 {
		t.Fatalf("unexpected wildcard MIME resolution: %+v (err=%v)", imgRes, err)
	}

	// 3. URI scheme match
	uriRes, err := actionSvc.ResolveFileHandler(ctx, &ecosystemv1.ResolveFileHandlerRequest{
		Filename: "oxwald-music://album/42",
	})
	if err != nil || len(uriRes.Handlers) != 1 || uriRes.Handlers[0].AppId != "oxwald-music" || uriRes.Handlers[0].Priority != 100 {
		t.Fatalf("unexpected URI scheme resolution: %+v (err=%v)", uriRes, err)
	}
}
