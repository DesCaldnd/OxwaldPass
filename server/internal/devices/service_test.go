package devices

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type memDeviceStore struct {
	mu          sync.RWMutex
	devices     map[string]*Device
	memberships map[string]map[string]bool // scopeKey -> userID -> bool
}

func newMemDeviceStore() *memDeviceStore {
	return &memDeviceStore{
		devices:     make(map[string]*Device),
		memberships: make(map[string]map[string]bool),
	}
}

func (m *memDeviceStore) addMembership(gt idv1.GroupType, groupID, userID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := GroupScope{GroupType: gt, GroupID: groupID}.Key()
	if m.memberships[k] == nil {
		m.memberships[k] = make(map[string]bool)
	}
	m.memberships[k][userID] = true
}

func (m *memDeviceStore) Create(_ context.Context, dev Device) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneDevice(dev)
	m.devices[dev.ID] = &cp
	out := cloneDevice(cp)
	return &out, nil
}

func (m *memDeviceStore) GetByID(_ context.Context, deviceID string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneDevice(*d)
	return &cp, nil
}

func (m *memDeviceStore) UpdateHeartbeat(_ context.Context, deviceID string, capabilities, lanEndpoints []string, lastSeenAt time.Time) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return nil, ErrNotFound
	}
	if d.RevokedAt != nil {
		return nil, ErrRevoked
	}
	d.Capabilities = append([]string(nil), capabilities...)
	d.LANEndpoints = append([]string(nil), lanEndpoints...)
	d.LastSeenAt = lastSeenAt
	cp := cloneDevice(*d)
	return &cp, nil
}

func (m *memDeviceStore) ListByUser(_ context.Context, userID string, includeRevoked bool) ([]*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Device
	for _, d := range m.devices {
		if d.UserID != userID {
			continue
		}
		if !includeRevoked && d.RevokedAt != nil {
			continue
		}
		cp := cloneDevice(*d)
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memDeviceStore) Revoke(_ context.Context, deviceID string, revokedAt time.Time) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return nil, ErrNotFound
	}
	if d.RevokedAt == nil {
		t := revokedAt
		d.RevokedAt = &t
	}
	cp := cloneDevice(*d)
	return &cp, nil
}

func (m *memDeviceStore) IsGroupMember(_ context.Context, groupType idv1.GroupType, groupID, userID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k := GroupScope{GroupType: groupType, GroupID: groupID}.Key()
	return m.memberships[k][userID], nil
}

func (m *memDeviceStore) ListGroupActiveDevices(_ context.Context, groupType idv1.GroupType, groupID string) ([]*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k := GroupScope{GroupType: groupType, GroupID: groupID}.Key()
	members := m.memberships[k]
	var out []*Device
	for _, d := range m.devices {
		if d.RevokedAt != nil || !members[d.UserID] {
			continue
		}
		cp := cloneDevice(*d)
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memDeviceStore) ListUserGroupScopes(_ context.Context, userID string) ([]GroupScope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	scopes := []GroupScope{{UserID: userID}}
	for k, members := range m.memberships {
		if !members[userID] {
			continue
		}
		if len(k) > 7 && k[:7] == "family:" {
			scopes = append(scopes, GroupScope{GroupType: idv1.GroupType_GROUP_TYPE_FAMILY, GroupID: k[7:]})
		} else if len(k) > 5 && k[:5] == "team:" {
			scopes = append(scopes, GroupScope{GroupType: idv1.GroupType_GROUP_TYPE_TEAM, GroupID: k[5:]})
		}
	}
	return scopes, nil
}

type fakePeersStream struct {
	grpc.ServerStream
	ctx  context.Context
	recv chan *idv1.WatchGroupPeersResponse
}

func (f *fakePeersStream) Context() context.Context { return f.ctx }
func (f *fakePeersStream) Send(resp *idv1.WatchGroupPeersResponse) error {
	f.recv <- resp
	return nil
}

func ctxUser(userID string) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{
		UserID:  userID,
		AppID:   "oxwald-sync",
		AppTier: auth.TierEcosystem,
	})
}

func genPubKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	return pub
}

func TestDeviceLifecycleAndSignedGroupKeyBundle(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	signer := func(payload []byte) ([]byte, string) {
		return ed25519.Sign(serverPriv, payload), "kid-test-1"
	}

	store := newMemDeviceStore()
	store.addMembership(idv1.GroupType_GROUP_TYPE_FAMILY, "fam-1", "alice")
	store.addMembership(idv1.GroupType_GROUP_TYPE_FAMILY, "fam-1", "bob")

	var revokedDevices []string
	svc := NewService(store, signer, WithOnDeviceRevoked(func(_ context.Context, _, deviceID, _ string) {
		revokedDevices = append(revokedDevices, deviceID)
	}))

	// Register devices for Alice and Bob.
	aliceDev, err := svc.RegisterDevice(ctxUser("alice"), &idv1.RegisterDeviceRequest{
		Name:         "Alice Laptop",
		Platform:     idv1.DevicePlatform_DEVICE_PLATFORM_LINUX,
		Ed25519Pub:   genPubKey(t),
		X25519Pub:    make([]byte, 32),
		Capabilities: []string{"p2p"},
		LanEndpoints: []string{"192.168.1.10:9000"},
	})
	if err != nil {
		t.Fatalf("RegisterDevice alice failed: %v", err)
	}

	bobDev, err := svc.RegisterDevice(ctxUser("bob"), &idv1.RegisterDeviceRequest{
		Name:       "Bob Phone",
		Platform:   idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		Ed25519Pub: genPubKey(t),
	})
	if err != nil {
		t.Fatalf("RegisterDevice bob failed: %v", err)
	}

	// Heartbeat updates Alice's device.
	hb, err := svc.UpdateDeviceHeartbeat(ctxUser("alice"), &idv1.UpdateDeviceHeartbeatRequest{
		DeviceId:     aliceDev.GetDevice().GetDeviceId(),
		Capabilities: []string{"p2p", "vault"},
		LanEndpoints: []string{"192.168.1.11:9000"},
	})
	if err != nil || hb.GetLastSeenAt() == nil {
		t.Fatalf("UpdateDeviceHeartbeat failed: %v", err)
	}

	// ListGroupDeviceKeys for Family returns both devices and a valid Ed25519 signature!
	keysResp, err := svc.ListGroupDeviceKeys(ctxUser("alice"), &idv1.ListGroupDeviceKeysRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_FAMILY,
		GroupId:   "fam-1",
	})
	if err != nil {
		t.Fatalf("ListGroupDeviceKeys failed: %v", err)
	}
	bundle := keysResp.GetBundle()
	if len(bundle.GetDevices()) != 2 {
		t.Fatalf("expected 2 devices in bundle, got %d", len(bundle.GetDevices()))
	}
	if bundle.GetSigningKeyId() != "kid-test-1" {
		t.Fatalf("unexpected signing_key_id: %q", bundle.GetSigningKeyId())
	}
	if !ed25519.Verify(serverPub, bundle.GetPayload(), bundle.GetServerSignatureEd25519()) {
		t.Fatalf("server Ed25519 signature verification failed")
	}

	// Non-member cannot list group keys.
	if _, err := svc.ListGroupDeviceKeys(ctxUser("eve"), &idv1.ListGroupDeviceKeysRequest{
		GroupType: idv1.GroupType_GROUP_TYPE_FAMILY,
		GroupId:   "fam-1",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for non-member, got %v", err)
	}

	// Revoke Bob's device -> excluded from active list and key bundle.
	if _, err := svc.RevokeDevice(ctxUser("bob"), &idv1.RevokeDeviceRequest{
		DeviceId: bobDev.GetDevice().GetDeviceId(),
		Reason:   "lost",
	}); err != nil {
		t.Fatalf("RevokeDevice failed: %v", err)
	}
	if len(revokedDevices) != 1 || revokedDevices[0] != bobDev.GetDevice().GetDeviceId() {
		t.Fatalf("expected revocation callback, got %+v", revokedDevices)
	}

	myDevs, err := svc.ListMyDevices(ctxUser("bob"), &idv1.ListMyDevicesRequest{IncludeRevoked: false})
	if err != nil || len(myDevs.GetDevices()) != 0 {
		t.Fatalf("expected 0 active devices for bob, got %d (err=%v)", len(myDevs.GetDevices()), err)
	}
	allDevs, err := svc.ListMyDevices(ctxUser("bob"), &idv1.ListMyDevicesRequest{IncludeRevoked: true})
	if err != nil || len(allDevs.GetDevices()) != 1 {
		t.Fatalf("expected 1 total device for bob, got %d (err=%v)", len(allDevs.GetDevices()), err)
	}
}

func TestWatchGroupPeersAndPublishP2PEndpoint(t *testing.T) {
	store := newMemDeviceStore()
	store.addMembership(idv1.GroupType_GROUP_TYPE_TEAM, "team-1", "alice")
	store.addMembership(idv1.GroupType_GROUP_TYPE_TEAM, "team-1", "bob")

	svc := NewService(store, func(b []byte) ([]byte, string) { return b, "kid" })

	bobDev, err := svc.RegisterDevice(ctxUser("bob"), &idv1.RegisterDeviceRequest{
		Name:       "Bob Desktop",
		Platform:   idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		Ed25519Pub: genPubKey(t),
	})
	if err != nil {
		t.Fatalf("RegisterDevice failed: %v", err)
	}

	// Alice starts watching team-1 peers.
	watchCtx, cancel := context.WithCancel(ctxUser("alice"))
	defer cancel()

	stream := &fakePeersStream{
		ctx:  watchCtx,
		recv: make(chan *idv1.WatchGroupPeersResponse, 8),
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.WatchGroupPeers(&idv1.WatchGroupPeersRequest{
			GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
			GroupId:   "team-1",
			AppId:     "oxwald-sync",
		}, stream)
	}()

	// Give subscription goroutine a moment to register.
	time.Sleep(25 * time.Millisecond)

	// Bob publishes P2P endpoint -> Alice receives ONLINE event.
	if _, err := svc.PublishP2PEndpoint(ctxUser("bob"), &idv1.PublishP2PEndpointRequest{
		DeviceId:  bobDev.GetDevice().GetDeviceId(),
		AppId:     "oxwald-sync",
		Addresses: []string{"192.168.1.50:4433"},
		TtlSec:    60,
	}); err != nil {
		t.Fatalf("PublishP2PEndpoint #1 failed: %v", err)
	}

	ev1 := <-stream.recv
	if ev1.GetEvent().GetType() != idv1.PeerEventType_PEER_EVENT_TYPE_ONLINE {
		t.Fatalf("expected ONLINE event, got %v", ev1.GetEvent().GetType())
	}

	// Bob updates P2P endpoint -> Alice receives UPDATED event.
	if _, err := svc.PublishP2PEndpoint(ctxUser("bob"), &idv1.PublishP2PEndpointRequest{
		DeviceId:  bobDev.GetDevice().GetDeviceId(),
		AppId:     "oxwald-sync",
		Addresses: []string{"192.168.1.51:4433"},
		TtlSec:    60,
	}); err != nil {
		t.Fatalf("PublishP2PEndpoint #2 failed: %v", err)
	}

	ev2 := <-stream.recv
	if ev2.GetEvent().GetType() != idv1.PeerEventType_PEER_EVENT_TYPE_UPDATED {
		t.Fatalf("expected UPDATED event, got %v", ev2.GetEvent().GetType())
	}

	// Bob revokes device -> Alice receives OFFLINE event.
	if _, err := svc.RevokeDevice(ctxUser("bob"), &idv1.RevokeDeviceRequest{
		DeviceId: bobDev.GetDevice().GetDeviceId(),
	}); err != nil {
		t.Fatalf("RevokeDevice failed: %v", err)
	}

	ev3 := <-stream.recv
	if ev3.GetEvent().GetType() != idv1.PeerEventType_PEER_EVENT_TYPE_OFFLINE {
		t.Fatalf("expected OFFLINE event, got %v", ev3.GetEvent().GetType())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("WatchGroupPeers exited with error: %v", err)
	}
}
