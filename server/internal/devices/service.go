package devices

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	maxDeviceNameLen    = 128
	defaultBundleTTL    = 15 * time.Minute
	defaultPeerTTLSec   = 60
	maxPeerTTLSec       = 300
	x25519PublicKeySize = 32
)

// Signer signs a payload with the server's active Ed25519 key and returns (signature, signingKeyID).
type Signer func(payload []byte) (signature []byte, signingKeyID string)

// OnDeviceRevokedFunc is invoked after a device is revoked.
type OnDeviceRevokedFunc func(ctx context.Context, userID, deviceID, reason string)

// Option configures a Devices Service.
type Option func(*Service)

// WithPeerHub supplies a custom PeerHub instance.
func WithPeerHub(hub *PeerHub) Option {
	return func(s *Service) {
		if hub != nil {
			s.hub = hub
		}
	}
}

// WithOnDeviceRevoked registers a callback fired after a device is revoked.
func WithOnDeviceRevoked(fn OnDeviceRevokedFunc) Option {
	return func(s *Service) {
		s.onDeviceRevoked = fn
	}
}

// WithBundleTTL configures the validity window of signed GroupDeviceKeysBundle responses.
func WithBundleTTL(ttl time.Duration) Option {
	return func(s *Service) {
		if ttl > 0 {
			s.bundleTTL = ttl
		}
	}
}

// WithClock overrides the clock used by Service (primarily for testing).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// Service implements idv1.DevicesServiceServer.
type Service struct {
	idv1.UnimplementedDevicesServiceServer
	store           Store
	signer          Signer
	hub             *PeerHub
	onDeviceRevoked OnDeviceRevokedFunc
	bundleTTL       time.Duration
	now             func() time.Time
}

// NewService constructs a DevicesService backed by store and Ed25519 signer.
func NewService(store Store, signer Signer, opts ...Option) *Service {
	s := &Service{
		store:     store,
		signer:    signer,
		hub:       NewPeerHub(),
		bundleTTL: defaultBundleTTL,
		now:       func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func requirePrincipal(ctx context.Context) (*auth.AuthPrincipal, error) {
	p, ok := auth.FromContext(ctx)
	if !ok || strings.TrimSpace(p.UserID) == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	return p, nil
}

// RegisterDevice registers a new device with its Ed25519 and optional X25519 public keys.
func (s *Service) RegisterDevice(ctx context.Context, req *idv1.RegisterDeviceRequest) (*idv1.RegisterDeviceResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	name := strings.TrimSpace(req.GetName())
	if name == "" || len(name) > maxDeviceNameLen {
		return nil, status.Errorf(codes.InvalidArgument, "device name must be 1..%d characters", maxDeviceNameLen)
	}
	if req.GetPlatform() == idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
		return nil, status.Error(codes.InvalidArgument, "platform is required")
	}
	if len(req.GetEd25519Pub()) != ed25519.PublicKeySize {
		return nil, status.Errorf(codes.InvalidArgument, "ed25519_pub must be %d bytes", ed25519.PublicKeySize)
	}
	if len(req.GetX25519Pub()) != 0 && len(req.GetX25519Pub()) != x25519PublicKeySize {
		return nil, status.Errorf(codes.InvalidArgument, "x25519_pub must be empty or %d bytes", x25519PublicKeySize)
	}

	now := s.now()
	dev, err := s.store.Create(ctx, Device{
		ID:           uuid.NewString(),
		UserID:       p.UserID,
		Name:         name,
		Platform:     req.GetPlatform(),
		Ed25519Pub:   append([]byte(nil), req.GetEd25519Pub()...),
		X25519Pub:    append([]byte(nil), req.GetX25519Pub()...),
		Capabilities: append([]string(nil), req.GetCapabilities()...),
		LANEndpoints: append([]string(nil), req.GetLanEndpoints()...),
		LastSeenAt:   now,
		CreatedAt:    now,
	})
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.RegisterDeviceResponse{
		Device: deviceToProto(dev),
	}, nil
}

// UpdateDeviceHeartbeat refreshes a device's capabilities, LAN endpoints, and last_seen_at timestamp.
func (s *Service) UpdateDeviceHeartbeat(ctx context.Context, req *idv1.UpdateDeviceHeartbeatRequest) (*idv1.UpdateDeviceHeartbeatResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	deviceID := strings.TrimSpace(req.GetDeviceId())
	if deviceID == "" {
		deviceID = strings.TrimSpace(p.DeviceID)
	}
	if deviceID == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	existing, err := s.store.GetByID(ctx, deviceID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if existing.UserID != p.UserID {
		return nil, status.Error(codes.PermissionDenied, "device belongs to another user")
	}
	if existing.RevokedAt != nil {
		return nil, status.Error(codes.FailedPrecondition, ErrRevoked.Error())
	}

	now := s.now()
	updated, err := s.store.UpdateHeartbeat(ctx, deviceID, req.GetCapabilities(), req.GetLanEndpoints(), now)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.UpdateDeviceHeartbeatResponse{
		LastSeenAt: timestamppb.New(updated.LastSeenAt),
	}, nil
}

// ListMyDevices lists the authenticated user's registered devices.
func (s *Service) ListMyDevices(ctx context.Context, req *idv1.ListMyDevicesRequest) (*idv1.ListMyDevicesResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}

	includeRevoked := false
	if req != nil {
		includeRevoked = req.GetIncludeRevoked()
	}

	devs, err := s.store.ListByUser(ctx, p.UserID, includeRevoked)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	out := make([]*idv1.Device, 0, len(devs))
	for _, d := range devs {
		out = append(out, deviceToProto(d))
	}
	return &idv1.ListMyDevicesResponse{Devices: out}, nil
}

// RevokeDevice revokes one of the caller's devices, removes its P2P endpoints, and notifies listeners.
func (s *Service) RevokeDevice(ctx context.Context, req *idv1.RevokeDeviceRequest) (*idv1.RevokeDeviceResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || strings.TrimSpace(req.GetDeviceId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	deviceID := strings.TrimSpace(req.GetDeviceId())
	existing, err := s.store.GetByID(ctx, deviceID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if existing.UserID != p.UserID {
		return nil, status.Error(codes.PermissionDenied, "device belongs to another user")
	}

	now := s.now()
	revoked, err := s.store.Revoke(ctx, deviceID, now)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	s.hub.RemoveDevice(deviceID, now)
	if s.onDeviceRevoked != nil {
		s.onDeviceRevoked(ctx, p.UserID, deviceID, strings.TrimSpace(req.GetReason()))
	}

	revokedAt := now
	if revoked.RevokedAt != nil {
		revokedAt = *revoked.RevokedAt
	}
	return &idv1.RevokeDeviceResponse{
		RevokedAt: timestamppb.New(revokedAt),
	}, nil
}

// ListGroupDeviceKeys returns a server-signed bundle of active device public keys
// for the caller's own devices or for a Family/Team the caller belongs to.
func (s *Service) ListGroupDeviceKeys(ctx context.Context, req *idv1.ListGroupDeviceKeysRequest) (*idv1.ListGroupDeviceKeysResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if s.signer == nil {
		return nil, status.Error(codes.Internal, "device key bundle signer is not configured")
	}

	var (
		gt      idv1.GroupType
		groupID string
	)
	if req != nil {
		gt = req.GetGroupType()
		groupID = strings.TrimSpace(req.GetGroupId())
	}

	var devs []*Device
	if gt == idv1.GroupType_GROUP_TYPE_UNSPECIFIED && groupID == "" {
		devs, err = s.store.ListByUser(ctx, p.UserID, false)
		if err != nil {
			return nil, mapStoreErr(err)
		}
	} else {
		if gt != idv1.GroupType_GROUP_TYPE_FAMILY && gt != idv1.GroupType_GROUP_TYPE_TEAM {
			return nil, status.Error(codes.InvalidArgument, "group_type must be FAMILY or TEAM")
		}
		if groupID == "" {
			return nil, status.Error(codes.InvalidArgument, "group_id is required when group_type is set")
		}
		isMember, err := s.store.IsGroupMember(ctx, gt, groupID, p.UserID)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if !isMember {
			return nil, status.Error(codes.PermissionDenied, "caller is not a member of the requested group")
		}
		devs, err = s.store.ListGroupActiveDevices(ctx, gt, groupID)
		if err != nil {
			return nil, mapStoreErr(err)
		}
	}

	sort.Slice(devs, func(i, j int) bool { return devs[i].ID < devs[j].ID })

	entries := make([]*idv1.DeviceKeyEntry, 0, len(devs))
	for _, d := range devs {
		if d.RevokedAt != nil {
			continue
		}
		entries = append(entries, &idv1.DeviceKeyEntry{
			DeviceId:     d.ID,
			UserId:       d.UserID,
			Name:         d.Name,
			Platform:     d.Platform,
			Ed25519Pub:   append([]byte(nil), d.Ed25519Pub...),
			X25519Pub:    append([]byte(nil), d.X25519Pub...),
			Capabilities: append([]string(nil), d.Capabilities...),
		})
	}

	now := s.now()
	expiresAt := now.Add(s.bundleTTL)

	unsigned := &idv1.GroupDeviceKeysBundle{
		GroupType: gt,
		GroupId:   groupID,
		Devices:   entries,
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(expiresAt),
	}

	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(unsigned)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to marshal device keys bundle")
	}

	sig, kid := s.signer(payload)
	if len(sig) == 0 {
		return nil, status.Error(codes.Internal, "failed to sign device keys bundle")
	}

	unsigned.Payload = payload
	unsigned.ServerSignatureEd25519 = sig
	unsigned.SigningKeyId = kid

	return &idv1.ListGroupDeviceKeysResponse{
		Bundle: unsigned,
	}, nil
}

// PublishP2PEndpoint publishes a device's P2P network endpoints to the in-memory peer hub
// and broadcasts presence updates to matching WatchGroupPeers streams.
func (s *Service) PublishP2PEndpoint(ctx context.Context, req *idv1.PublishP2PEndpointRequest) (*idv1.PublishP2PEndpointResponse, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	deviceID := strings.TrimSpace(req.GetDeviceId())
	if deviceID == "" {
		deviceID = strings.TrimSpace(p.DeviceID)
	}
	if deviceID == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	appID := strings.TrimSpace(req.GetAppId())
	if appID == "" {
		appID = strings.TrimSpace(p.AppID)
	}
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}
	if len(req.GetAddresses()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one address is required")
	}

	dev, err := s.store.GetByID(ctx, deviceID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if dev.UserID != p.UserID {
		return nil, status.Error(codes.PermissionDenied, "device belongs to another user")
	}
	if dev.RevokedAt != nil {
		return nil, status.Error(codes.FailedPrecondition, ErrRevoked.Error())
	}

	ttlSec := req.GetTtlSec()
	if ttlSec == 0 {
		ttlSec = defaultPeerTTLSec
	}
	if ttlSec > maxPeerTTLSec {
		ttlSec = maxPeerTTLSec
	}

	scopes, err := s.store.ListUserGroupScopes(ctx, p.UserID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if len(scopes) == 0 {
		scopes = []GroupScope{{UserID: p.UserID}}
	}

	now := s.now()
	meta := make(map[string]string, len(req.GetMetadata()))
	for k, v := range req.GetMetadata() {
		meta[k] = v
	}

	ep := &idv1.PeerEndpoint{
		DeviceId:     deviceID,
		UserId:       p.UserID,
		AppId:        appID,
		Addresses:    append([]string(nil), req.GetAddresses()...),
		Capabilities: append([]string(nil), req.GetCapabilities()...),
		Metadata:     meta,
		UpdatedAt:    timestamppb.New(now),
		ExpiresAt:    timestamppb.New(now.Add(time.Duration(ttlSec) * time.Second)),
	}

	s.hub.Publish(scopes, ep, now)

	return &idv1.PublishP2PEndpointResponse{
		Endpoint: ep,
	}, nil
}

// WatchGroupPeers streams real-time peer presence updates for the requested group scope.
func (s *Service) WatchGroupPeers(req *idv1.WatchGroupPeersRequest, stream grpc.ServerStreamingServer[idv1.WatchGroupPeersResponse]) error {
	ctx := stream.Context()
	p, err := requirePrincipal(ctx)
	if err != nil {
		return err
	}

	var scope GroupScope
	var appID string
	if req != nil {
		appID = strings.TrimSpace(req.GetAppId())
		gt := req.GetGroupType()
		groupID := strings.TrimSpace(req.GetGroupId())
		if gt == idv1.GroupType_GROUP_TYPE_UNSPECIFIED && groupID == "" {
			scope = GroupScope{UserID: p.UserID}
		} else {
			if gt != idv1.GroupType_GROUP_TYPE_FAMILY && gt != idv1.GroupType_GROUP_TYPE_TEAM {
				return status.Error(codes.InvalidArgument, "group_type must be FAMILY or TEAM")
			}
			if groupID == "" {
				return status.Error(codes.InvalidArgument, "group_id is required when group_type is set")
			}
			isMember, err := s.store.IsGroupMember(ctx, gt, groupID, p.UserID)
			if err != nil {
				return mapStoreErr(err)
			}
			if !isMember {
				return status.Error(codes.PermissionDenied, "caller is not a member of the requested group")
			}
			scope = GroupScope{GroupType: gt, GroupID: groupID}
		}
	} else {
		scope = GroupScope{UserID: p.UserID}
	}

	now := s.now()
	snapshot, ch, cancel := s.hub.Subscribe(scope, appID, now)
	defer cancel()

	for _, ep := range snapshot {
		if err := stream.Send(&idv1.WatchGroupPeersResponse{
			Event: &idv1.PeerEvent{
				Type:       idv1.PeerEventType_PEER_EVENT_TYPE_ONLINE,
				Peer:       ep,
				OccurredAt: timestamppb.New(now),
			},
		}); err != nil {
			return err
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(&idv1.WatchGroupPeersResponse{Event: ev}); err != nil {
				return err
			}
		}
	}
}

func mapStoreErr(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrRevoked):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return status.Error(codes.Internal, "internal devices store error")
	}
}

func deviceToProto(d *Device) *idv1.Device {
	if d == nil {
		return nil
	}
	out := &idv1.Device{
		DeviceId:     d.ID,
		UserId:       d.UserID,
		Name:         d.Name,
		Platform:     d.Platform,
		Ed25519Pub:   append([]byte(nil), d.Ed25519Pub...),
		X25519Pub:    append([]byte(nil), d.X25519Pub...),
		Capabilities: append([]string(nil), d.Capabilities...),
		LanEndpoints: append([]string(nil), d.LANEndpoints...),
	}
	if !d.LastSeenAt.IsZero() {
		out.LastSeenAt = timestamppb.New(d.LastSeenAt)
	}
	if d.RevokedAt != nil {
		out.RevokedAt = timestamppb.New(*d.RevokedAt)
	}
	return out
}
