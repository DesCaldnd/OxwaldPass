package auth

import (
	"context"
	"sync"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	defaultSubscriberBuffer = 64
	defaultHistoryLimit     = 1024
)

// RevocationHub is a thread-safe in-memory pub/sub hub that broadcasts RevocationEvents
// to active gRPC subscribers with non-blocking backpressure handling and replay support.
type RevocationHub struct {
	mu           sync.RWMutex
	subscribers  map[uint64]chan *idv1.RevocationEvent
	nextID       uint64
	bufferSize   int
	history      []*idv1.RevocationEvent
	historyLimit int
	now          func() time.Time
}

// NewRevocationHub creates a RevocationHub with the given per-subscriber channel buffer size.
func NewRevocationHub(bufferSize int) *RevocationHub {
	if bufferSize <= 0 {
		bufferSize = defaultSubscriberBuffer
	}
	return &RevocationHub{
		subscribers:  make(map[uint64]chan *idv1.RevocationEvent),
		bufferSize:   bufferSize,
		historyLimit: defaultHistoryLimit,
		now:          time.Now,
	}
}

// SetClock overrides the clock used by RevocationHub (primarily for tests).
func (h *RevocationHub) SetClock(now func() time.Time) {
	if now != nil {
		h.mu.Lock()
		h.now = now
		h.mu.Unlock()
	}
}

// Publish broadcasts ev to all active subscribers without blocking on slow consumers.
// If a subscriber's buffer is full, the oldest queued event is dropped in favor of the latest event.
func (h *RevocationHub) Publish(ev *idv1.RevocationEvent) {
	if ev == nil {
		return
	}
	cloned := proto.Clone(ev).(*idv1.RevocationEvent)
	if cloned.EventId == "" {
		cloned.EventId = db.NewUUIDv7().String()
	}
	if cloned.RevokedAt == nil {
		cloned.RevokedAt = timestamppb.New(h.now().UTC())
	}

	h.mu.Lock()
	h.history = append(h.history, cloned)
	if len(h.history) > h.historyLimit {
		h.history = h.history[len(h.history)-h.historyLimit:]
	}
	subs := make([]chan *idv1.RevocationEvent, 0, len(h.subscribers))
	for _, ch := range h.subscribers {
		subs = append(subs, ch)
	}
	h.mu.Unlock()

	for _, ch := range subs {
		deliverNonBlocking(ch, cloned)
	}
}

// Subscribe registers a new subscriber and returns its event channel and an unsubscribe function.
// If since is non-nil, historical events with RevokedAt strictly after *since are replayed.
func (h *RevocationHub) Subscribe(ctx context.Context, since *time.Time) (<-chan *idv1.RevocationEvent, func()) {
	ch := make(chan *idv1.RevocationEvent, h.bufferSize)

	h.mu.Lock()
	id := h.nextID
	h.nextID++
	h.subscribers[id] = ch

	var replay []*idv1.RevocationEvent
	if since != nil {
		for _, ev := range h.history {
			if ev.RevokedAt != nil && ev.RevokedAt.AsTime().After(*since) {
				replay = append(replay, ev)
			}
		}
	}
	h.mu.Unlock()

	for _, ev := range replay {
		deliverNonBlocking(ch, ev)
	}

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if existing, ok := h.subscribers[id]; ok {
				delete(h.subscribers, id)
				close(existing)
			}
			h.mu.Unlock()
		})
	}

	if ctx != nil {
		go func() {
			<-ctx.Done()
			unsubscribe()
		}()
	}

	return ch, unsubscribe
}

// SubscriberCount returns the number of currently active subscribers.
func (h *RevocationHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subscribers)
}

// RevokeDevice publishes a device revocation event.
func (h *RevocationHub) RevokeDevice(userID, deviceID, reason string) {
	h.Publish(&idv1.RevocationEvent{
		Kind:     idv1.RevocationKind_REVOCATION_KIND_DEVICE,
		UserId:   userID,
		DeviceId: deviceID,
		Reason:   reason,
	})
}

// RevokeSession publishes a session revocation event.
func (h *RevocationHub) RevokeSession(userID, sessionID, reason string) {
	h.Publish(&idv1.RevocationEvent{
		Kind:      idv1.RevocationKind_REVOCATION_KIND_SESSION,
		UserId:    userID,
		SessionId: sessionID,
		Reason:    reason,
	})
}

// RevokeUser publishes a user revocation event.
func (h *RevocationHub) RevokeUser(userID, reason string) {
	h.Publish(&idv1.RevocationEvent{
		Kind:   idv1.RevocationKind_REVOCATION_KIND_USER,
		UserId: userID,
		Reason: reason,
	})
}

// RevokeGroupMembership publishes a group membership revocation event.
func (h *RevocationHub) RevokeGroupMembership(userID, groupID, reason string) {
	h.Publish(&idv1.RevocationEvent{
		Kind:    idv1.RevocationKind_REVOCATION_KIND_GROUP_MEMBERSHIP,
		UserId:  userID,
		GroupId: groupID,
		Reason:  reason,
	})
}

func deliverNonBlocking(ch chan *idv1.RevocationEvent, ev *idv1.RevocationEvent) {
	// Channel might be closed concurrently during unsubscribe; guard safely.
	defer func() {
		_ = recover()
	}()
	select {
	case ch <- ev:
		return
	default:
	}
	// Backpressure: drop oldest event and enqueue latest.
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- ev:
	default:
	}
}
