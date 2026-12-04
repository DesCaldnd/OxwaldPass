package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultQRChallengeTTL = 3 * time.Minute

	QRStatusPending  = "PENDING"
	QRStatusApproved = "APPROVED"
	QRStatusDenied   = "DENIED"
	QRStatusExpired  = "EXPIRED"
	QRStatusConsumed = "CONSUMED"
)

var (
	ErrQRChallengeNotFound = errors.New("auth: qr challenge not found")
	ErrQRChallengeExpired  = errors.New("auth: qr challenge expired")
	ErrQRChallengeResolved = errors.New("auth: qr challenge already resolved")
	ErrQRNumberMismatch    = errors.New("auth: qr number matching failed")
	ErrDeviceNotFound      = errors.New("auth: approver device not found or revoked")
)

// QRChallenge represents a row in qr_login_challenges plus optional OIDC metadata.
type QRChallenge struct {
	ID                   uuid.UUID
	ChallengeTokenHash   string
	MatchNumber          int16
	DecoyNumbers         []int16
	AppID                string
	RequestingDeviceName string
	RequestingPlatform   string
	RequestingIP         string
	Status               string
	ApprovedByUserID     *uuid.UUID
	ApprovedByDeviceID   *uuid.UUID
	AuthCode             string
	RedirectURI          string
	CodeChallenge        string
	Scopes               []string
	ExpiresAt            time.Time
	CreatedAt            time.Time
}

// QRStore persists QR login challenges and resolves approver device keys.
type QRStore interface {
	CreateQRChallenge(ctx context.Context, ch QRChallenge) error
	GetQRChallenge(ctx context.Context, id uuid.UUID) (QRChallenge, error)
	UpdateQRChallengeStatus(ctx context.Context, id uuid.UUID, status string, userID, deviceID *uuid.UUID, authCode string) error
	GetDevicePublicKey(ctx context.Context, deviceID uuid.UUID) (userID uuid.UUID, pubKey ed25519.PublicKey, err error)
}

// AuthCodeIssuer issues an OAuth authorization code when a QR challenge is approved.
type AuthCodeIssuer func(ctx context.Context, ch QRChallenge, userID, deviceID uuid.UUID) (code string, redirectURI string, err error)

// QRApprovalMessage returns the canonical bytes signed by the approving device's Ed25519 key.
func QRApprovalMessage(challengeID string, selectedNumber uint32, approve bool) []byte {
	return []byte(fmt.Sprintf("oxwald-qr-approve:%s:%d:%t", challengeID, selectedNumber, approve))
}

// QRManager orchestrates QR login challenges, number matching, device signature verification, and live notifications.
type QRManager struct {
	store      QRStore
	codeIssuer AuthCodeIssuer
	ttl        time.Duration
	now        func() time.Time

	mu      sync.Mutex
	waiters map[uuid.UUID]map[uint64]chan *idv1.QrLoginStatus
	nextID  uint64
}

// NewQRManager constructs a QRManager.
func NewQRManager(store QRStore, codeIssuer AuthCodeIssuer) *QRManager {
	if store == nil {
		store = NewMemoryQRStore()
	}
	return &QRManager{
		store:      store,
		codeIssuer: codeIssuer,
		ttl:        DefaultQRChallengeTTL,
		now:        time.Now,
		waiters:    make(map[uuid.UUID]map[uint64]chan *idv1.QrLoginStatus),
	}
}

// SetClock overrides the clock used by QRManager (primarily for tests).
func (m *QRManager) SetClock(now func() time.Time) {
	if now != nil {
		m.now = now
	}
}

// SetTTL overrides the challenge expiration TTL.
func (m *QRManager) SetTTL(ttl time.Duration) {
	if ttl > 0 {
		m.ttl = ttl
	}
}

// Start creates a new QR login challenge with 2-digit number matching (1 expected + 2 decoys).
func (m *QRManager) Start(ctx context.Context, req *idv1.StartQrLoginRequest) (*idv1.StartQrLoginResponse, error) {
	if req == nil || req.GetClientId() == "" {
		return nil, errors.New("auth: client_id is required")
	}

	token, err := RandomToken(32)
	if err != nil {
		return nil, err
	}

	matchNum, decoys, choices, err := generateNumberMatchingChoices()
	if err != nil {
		return nil, err
	}

	now := m.now().UTC()
	exp := now.Add(m.ttl)
	id := db.NewUUIDv7()

	ch := QRChallenge{
		ID:                   id,
		ChallengeTokenHash:   HashToken(token),
		MatchNumber:          matchNum,
		DecoyNumbers:         decoys,
		AppID:                req.GetClientId(),
		RequestingDeviceName: req.GetDeviceName(),
		Status:               QRStatusPending,
		CodeChallenge:        req.GetCodeChallenge(),
		Scopes:               append([]string(nil), req.GetScopes()...),
		ExpiresAt:            exp,
		CreatedAt:            now,
	}

	if err := m.store.CreateQRChallenge(ctx, ch); err != nil {
		return nil, fmt.Errorf("auth: create qr challenge: %w", err)
	}

	return &idv1.StartQrLoginResponse{
		ChallengeId:           id.String(),
		QrPayload:             fmt.Sprintf("oxwald://qr-login?c=%s&t=%s", id.String(), token),
		NumberMatchingChoices: choices,
		ExpectedNumber:        uint32(matchNum),
		ExpiresAt:             timestamppb.New(exp),
	}, nil
}

// Approve validates the approver device's Ed25519 signature and selected number, then approves or denies the challenge.
func (m *QRManager) Approve(ctx context.Context, req *idv1.ApproveQrLoginRequest) (*idv1.ApproveQrLoginResponse, error) {
	if req == nil || req.GetChallengeId() == "" || req.GetApproverDeviceId() == "" {
		return nil, errors.New("auth: challenge_id and approver_device_id are required")
	}

	challengeID, err := uuid.Parse(req.GetChallengeId())
	if err != nil {
		return nil, ErrQRChallengeNotFound
	}
	deviceID, err := uuid.Parse(req.GetApproverDeviceId())
	if err != nil {
		return nil, ErrDeviceNotFound
	}

	ch, err := m.store.GetQRChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	now := m.now().UTC()
	if !now.Before(ch.ExpiresAt) {
		_ = m.store.UpdateQRChallengeStatus(ctx, challengeID, QRStatusExpired, nil, nil, "")
		m.notify(challengeID, &idv1.QrLoginStatus{
			ChallengeId: challengeID.String(),
			State:       idv1.QrLoginState_QR_LOGIN_STATE_EXPIRED,
			UpdatedAt:   timestamppb.New(now),
		})
		return nil, ErrQRChallengeExpired
	}
	if ch.Status != QRStatusPending {
		return nil, ErrQRChallengeResolved
	}

	userID, pubKey, err := m.store.GetDevicePublicKey(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	msg := QRApprovalMessage(req.GetChallengeId(), req.GetSelectedNumber(), req.GetApprove())
	if len(pubKey) != ed25519.PublicKeySize || !ed25519.Verify(pubKey, msg, req.GetDeviceSignatureEd25519()) {
		return nil, ErrInvalidSignature
	}

	if !req.GetApprove() {
		if err := m.store.UpdateQRChallengeStatus(ctx, challengeID, QRStatusDenied, &userID, &deviceID, ""); err != nil {
			return nil, err
		}
		m.notify(challengeID, &idv1.QrLoginStatus{
			ChallengeId: challengeID.String(),
			State:       idv1.QrLoginState_QR_LOGIN_STATE_DENIED,
			UpdatedAt:   timestamppb.New(now),
		})
		return &idv1.ApproveQrLoginResponse{Approved: false}, nil
	}

	if req.GetSelectedNumber() != uint32(ch.MatchNumber) {
		_ = m.store.UpdateQRChallengeStatus(ctx, challengeID, QRStatusDenied, &userID, &deviceID, "")
		m.notify(challengeID, &idv1.QrLoginStatus{
			ChallengeId: challengeID.String(),
			State:       idv1.QrLoginState_QR_LOGIN_STATE_DENIED,
			UpdatedAt:   timestamppb.New(now),
		})
		return nil, ErrQRNumberMismatch
	}

	var authCode, redirectURI string
	if m.codeIssuer != nil {
		authCode, redirectURI, err = m.codeIssuer(ctx, ch, userID, deviceID)
		if err != nil {
			return nil, fmt.Errorf("auth: issue qr auth code: %w", err)
		}
	} else {
		authCode, err = RandomToken(32)
		if err != nil {
			return nil, err
		}
	}

	if err := m.store.UpdateQRChallengeStatus(ctx, challengeID, QRStatusApproved, &userID, &deviceID, authCode); err != nil {
		return nil, err
	}

	m.notify(challengeID, &idv1.QrLoginStatus{
		ChallengeId:       challengeID.String(),
		State:             idv1.QrLoginState_QR_LOGIN_STATE_APPROVED,
		AuthorizationCode: authCode,
		RedirectUri:       redirectURI,
		UpdatedAt:         timestamppb.New(now),
	})

	return &idv1.ApproveQrLoginResponse{Approved: true}, nil
}

// GetStatus returns the current QrLoginStatus for challengeID.
func (m *QRManager) GetStatus(ctx context.Context, challengeID uuid.UUID) (*idv1.QrLoginStatus, time.Time, error) {
	ch, err := m.store.GetQRChallenge(ctx, challengeID)
	if err != nil {
		return nil, time.Time{}, err
	}
	now := m.now().UTC()
	state := mapQRStatusToProto(ch.Status)
	if state == idv1.QrLoginState_QR_LOGIN_STATE_PENDING && !now.Before(ch.ExpiresAt) {
		state = idv1.QrLoginState_QR_LOGIN_STATE_EXPIRED
		_ = m.store.UpdateQRChallengeStatus(ctx, challengeID, QRStatusExpired, nil, nil, "")
	}
	return &idv1.QrLoginStatus{
		ChallengeId:       ch.ID.String(),
		State:             state,
		AuthorizationCode: ch.AuthCode,
		RedirectUri:       ch.RedirectURI,
		UpdatedAt:         timestamppb.New(now),
	}, ch.ExpiresAt, nil
}

// SubscribeStatus subscribes to live status transitions for challengeID.
func (m *QRManager) SubscribeStatus(challengeID uuid.UUID) (<-chan *idv1.QrLoginStatus, func()) {
	ch := make(chan *idv1.QrLoginStatus, 4)
	m.mu.Lock()
	id := m.nextID
	m.nextID++
	if m.waiters[challengeID] == nil {
		m.waiters[challengeID] = make(map[uint64]chan *idv1.QrLoginStatus)
	}
	m.waiters[challengeID][id] = ch
	m.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			m.mu.Lock()
			if set, ok := m.waiters[challengeID]; ok {
				if existing, ok := set[id]; ok {
					delete(set, id)
					close(existing)
				}
				if len(set) == 0 {
					delete(m.waiters, challengeID)
				}
			}
			m.mu.Unlock()
		})
	}
}

func (m *QRManager) notify(challengeID uuid.UUID, status *idv1.QrLoginStatus) {
	m.mu.Lock()
	set := m.waiters[challengeID]
	chans := make([]chan *idv1.QrLoginStatus, 0, len(set))
	for _, ch := range set {
		chans = append(chans, ch)
	}
	m.mu.Unlock()

	for _, ch := range chans {
		func() {
			defer func() { _ = recover() }()
			select {
			case ch <- status:
			default:
			}
		}()
	}
}

func mapQRStatusToProto(status string) idv1.QrLoginState {
	switch status {
	case QRStatusPending:
		return idv1.QrLoginState_QR_LOGIN_STATE_PENDING
	case QRStatusApproved, QRStatusConsumed:
		return idv1.QrLoginState_QR_LOGIN_STATE_APPROVED
	case QRStatusDenied:
		return idv1.QrLoginState_QR_LOGIN_STATE_DENIED
	case QRStatusExpired:
		return idv1.QrLoginState_QR_LOGIN_STATE_EXPIRED
	default:
		return idv1.QrLoginState_QR_LOGIN_STATE_UNSPECIFIED
	}
}

func generateNumberMatchingChoices() (match int16, decoys []int16, choices []uint32, err error) {
	seen := make(map[int16]struct{}, 3)
	nums := make([]int16, 0, 3)
	for len(nums) < 3 {
		n, err := rand.Int(rand.Reader, big.NewInt(90)) // 0..89 -> +10 => 10..99
		if err != nil {
			return 0, nil, nil, fmt.Errorf("auth: random match number: %w", err)
		}
		v := int16(n.Int64() + 10)
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		nums = append(nums, v)
	}
	match = nums[0]
	decoys = []int16{nums[1], nums[2]}

	// Fisher-Yates shuffle of choices
	choices = []uint32{uint32(nums[0]), uint32(nums[1]), uint32(nums[2])}
	for i := len(choices) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return 0, nil, nil, err
		}
		j := int(jBig.Int64())
		choices[i], choices[j] = choices[j], choices[i]
	}
	return match, decoys, choices, nil
}

// MemoryQRStore is an in-memory QRStore for tests.
type MemoryQRStore struct {
	mu         sync.RWMutex
	challenges map[uuid.UUID]QRChallenge
	devices    map[uuid.UUID]memoryDevice
}

type memoryDevice struct {
	userID uuid.UUID
	pubKey ed25519.PublicKey
}

func NewMemoryQRStore() *MemoryQRStore {
	return &MemoryQRStore{
		challenges: make(map[uuid.UUID]QRChallenge),
		devices:    make(map[uuid.UUID]memoryDevice),
	}
}

func (s *MemoryQRStore) RegisterDevice(deviceID, userID uuid.UUID, pubKey ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[deviceID] = memoryDevice{userID: userID, pubKey: pubKey}
}

func (s *MemoryQRStore) CreateQRChallenge(_ context.Context, ch QRChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenges[ch.ID] = ch
	return nil
}

func (s *MemoryQRStore) GetQRChallenge(_ context.Context, id uuid.UUID) (QRChallenge, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.challenges[id]
	if !ok {
		return QRChallenge{}, ErrQRChallengeNotFound
	}
	return ch, nil
}

func (s *MemoryQRStore) UpdateQRChallengeStatus(_ context.Context, id uuid.UUID, status string, userID, deviceID *uuid.UUID, authCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.challenges[id]
	if !ok {
		return ErrQRChallengeNotFound
	}
	ch.Status = status
	ch.ApprovedByUserID = userID
	ch.ApprovedByDeviceID = deviceID
	if authCode != "" {
		ch.AuthCode = authCode
	}
	s.challenges[id] = ch
	return nil
}

func (s *MemoryQRStore) GetDevicePublicKey(_ context.Context, deviceID uuid.UUID) (uuid.UUID, ed25519.PublicKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return uuid.Nil, nil, ErrDeviceNotFound
	}
	return d.userID, d.pubKey, nil
}

// PGQRStore implements QRStore against PostgreSQL qr_login_challenges and devices tables.
type PGQRStore struct {
	pool *pgxpool.Pool
}

func NewPGQRStore(pool *pgxpool.Pool) *PGQRStore {
	return &PGQRStore{pool: pool}
}

func (s *PGQRStore) CreateQRChallenge(ctx context.Context, ch QRChallenge) error {
	var ipVal any
	if ch.RequestingIP != "" {
		if parsed := net.ParseIP(ch.RequestingIP); parsed != nil {
			ipVal = parsed.String()
		}
	}
	const query = `
INSERT INTO qr_login_challenges (
	id, challenge_token_hash, match_number, decoy_numbers, app_id,
	requesting_device_name, requesting_platform, requesting_ip,
	status, auth_code, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`

	_, err := s.pool.Exec(ctx, query,
		ch.ID, ch.ChallengeTokenHash, ch.MatchNumber, ch.DecoyNumbers, ch.AppID,
		ch.RequestingDeviceName, ch.RequestingPlatform, ipVal,
		ch.Status, ch.AuthCode, ch.ExpiresAt, ch.CreatedAt)
	return err
}

func (s *PGQRStore) GetQRChallenge(ctx context.Context, id uuid.UUID) (QRChallenge, error) {
	const query = `
SELECT id, challenge_token_hash, match_number, decoy_numbers, app_id,
       requesting_device_name, requesting_platform, COALESCE(host(requesting_ip), ''),
       status, approved_by_user_id, approved_by_device_id, auth_code, expires_at, created_at
FROM qr_login_challenges
WHERE id = $1`

	var ch QRChallenge
	err := s.pool.QueryRow(ctx, query, id).Scan(
		&ch.ID, &ch.ChallengeTokenHash, &ch.MatchNumber, &ch.DecoyNumbers, &ch.AppID,
		&ch.RequestingDeviceName, &ch.RequestingPlatform, &ch.RequestingIP,
		&ch.Status, &ch.ApprovedByUserID, &ch.ApprovedByDeviceID, &ch.AuthCode,
		&ch.ExpiresAt, &ch.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return QRChallenge{}, ErrQRChallengeNotFound
	}
	return ch, err
}

func (s *PGQRStore) UpdateQRChallengeStatus(ctx context.Context, id uuid.UUID, status string, userID, deviceID *uuid.UUID, authCode string) error {
	const query = `
UPDATE qr_login_challenges
SET status = $2,
    approved_by_user_id = COALESCE($3, approved_by_user_id),
    approved_by_device_id = COALESCE($4, approved_by_device_id),
    auth_code = CASE WHEN $5 <> '' THEN $5 ELSE auth_code END
WHERE id = $1`

	tag, err := s.pool.Exec(ctx, query, id, status, userID, deviceID, authCode)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrQRChallengeNotFound
	}
	return nil
}

func (s *PGQRStore) GetDevicePublicKey(ctx context.Context, deviceID uuid.UUID) (uuid.UUID, ed25519.PublicKey, error) {
	const query = `
SELECT user_id, ed25519_pub
FROM devices
WHERE id = $1 AND revoked_at IS NULL`

	var (
		userID uuid.UUID
		pubRaw []byte
	)
	err := s.pool.QueryRow(ctx, query, deviceID).Scan(&userID, &pubRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil, ErrDeviceNotFound
	}
	if err != nil {
		return uuid.Nil, nil, err
	}
	if len(pubRaw) != ed25519.PublicKeySize {
		return uuid.Nil, nil, ErrInvalidSignature
	}
	return userID, ed25519.PublicKey(pubRaw), nil
}
