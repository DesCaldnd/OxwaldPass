package devices

import (
	"sync"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type peerKey struct {
	deviceID string
	appID    string
}

type peerRecord struct {
	endpoint *idv1.PeerEndpoint
	scopes   map[string]struct{}
}

type subscriber struct {
	appID string
	ch    chan *idv1.PeerEvent
}

// PeerHub is an in-memory pub/sub hub for P2P peer discovery (WatchGroupPeers).
type PeerHub struct {
	mu          sync.RWMutex
	peers       map[peerKey]*peerRecord
	subscribers map[string]map[*subscriber]struct{} // scopeKey -> set of subscribers
}

// NewPeerHub initializes an empty PeerHub.
func NewPeerHub() *PeerHub {
	return &PeerHub{
		peers:       make(map[peerKey]*peerRecord),
		subscribers: make(map[string]map[*subscriber]struct{}),
	}
}

// Publish registers or updates a peer endpoint across all given group scopes
// and notifies matching subscribers.
func (h *PeerHub) Publish(scopes []GroupScope, ep *idv1.PeerEndpoint, now time.Time) idv1.PeerEventType {
	h.mu.Lock()
	defer h.mu.Unlock()

	key := peerKey{deviceID: ep.GetDeviceId(), appID: ep.GetAppId()}
	existing, exists := h.peers[key]

	eventType := idv1.PeerEventType_PEER_EVENT_TYPE_ONLINE
	if exists && existing.endpoint.GetExpiresAt() != nil && existing.endpoint.GetExpiresAt().AsTime().After(now) {
		eventType = idv1.PeerEventType_PEER_EVENT_TYPE_UPDATED
	}

	scopeSet := make(map[string]struct{}, len(scopes))
	for _, sc := range scopes {
		scopeSet[sc.Key()] = struct{}{}
	}

	cloned := proto.Clone(ep).(*idv1.PeerEndpoint)
	h.peers[key] = &peerRecord{
		endpoint: cloned,
		scopes:   scopeSet,
	}

	ev := &idv1.PeerEvent{
		Type:       eventType,
		Peer:       cloned,
		OccurredAt: timestamppb.New(now),
	}
	h.broadcastLocked(scopeSet, ev)
	return eventType
}

// RemoveDevice removes all active endpoints for deviceID and emits OFFLINE events.
func (h *PeerHub) RemoveDevice(deviceID string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for k, rec := range h.peers {
		if k.deviceID != deviceID {
			continue
		}
		ev := &idv1.PeerEvent{
			Type:       idv1.PeerEventType_PEER_EVENT_TYPE_OFFLINE,
			Peer:       proto.Clone(rec.endpoint).(*idv1.PeerEndpoint),
			OccurredAt: timestamppb.New(now),
		}
		h.broadcastLocked(rec.scopes, ev)
		delete(h.peers, k)
	}
}

// Subscribe returns a snapshot of currently active peers for scope (optionally filtered by appID),
// a live event channel, and a cancel function to unsubscribe cleanly.
func (h *PeerHub) Subscribe(scope GroupScope, appID string, now time.Time) ([]*idv1.PeerEndpoint, <-chan *idv1.PeerEvent, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()

	scopeKey := scope.Key()
	var snapshot []*idv1.PeerEndpoint
	for k, rec := range h.peers {
		if rec.endpoint.GetExpiresAt() != nil && !rec.endpoint.GetExpiresAt().AsTime().After(now) {
			delete(h.peers, k)
			continue
		}
		if _, ok := rec.scopes[scopeKey]; !ok {
			continue
		}
		if appID != "" && rec.endpoint.GetAppId() != appID {
			continue
		}
		snapshot = append(snapshot, proto.Clone(rec.endpoint).(*idv1.PeerEndpoint))
	}

	sub := &subscriber{
		appID: appID,
		ch:    make(chan *idv1.PeerEvent, 32),
	}
	if h.subscribers[scopeKey] == nil {
		h.subscribers[scopeKey] = make(map[*subscriber]struct{})
	}
	h.subscribers[scopeKey][sub] = struct{}{}

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if subs := h.subscribers[scopeKey]; subs != nil {
				delete(subs, sub)
				if len(subs) == 0 {
					delete(h.subscribers, scopeKey)
				}
			}
			close(sub.ch)
		})
	}

	return snapshot, sub.ch, cancel
}

func (h *PeerHub) broadcastLocked(scopeKeys map[string]struct{}, ev *idv1.PeerEvent) {
	notified := make(map[*subscriber]struct{})
	for scopeKey := range scopeKeys {
		for sub := range h.subscribers[scopeKey] {
			if _, seen := notified[sub]; seen {
				continue
			}
			if sub.appID != "" && sub.appID != ev.GetPeer().GetAppId() {
				continue
			}
			notified[sub] = struct{}{}
			select {
			case sub.ch <- proto.Clone(ev).(*idv1.PeerEvent):
			default:
				// Drop oldest/skip if subscriber is slow to avoid blocking publishers.
			}
		}
	}
}
