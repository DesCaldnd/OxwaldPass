package ecosystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"

	"github.com/DesCaldnd/OxwaldPass/server/internal/fcm"
	"github.com/google/uuid"
)

type ReleasePushSubscription struct {
	SessionID uuid.UUID
	Token     string
}

// ReleasePushClient sends a data message that the Android client displays as a system notification.
type ReleasePushClient interface {
	Send(ctx context.Context, token string, data map[string]string) error
}

// DeliverStoredReleaseNotification sends the inbox event through the normal
// path and publishes an Android system notification for verified Android releases.
func (s *NotifyService) DeliverStoredReleaseNotification(ctx context.Context, saved NotificationRecord, android bool, version string) {
	s.DeliverStoredNotification(ctx, saved)
	if !android || s.releasePush == nil {
		return
	}
	subscriptions, err := s.store.ListUserReleasePushSubscriptions(ctx, saved.UserID, saved.AppID)
	if err != nil {
		slog.Warn("release push subscriptions unavailable")
		return
	}
	for _, subscription := range subscriptions {
		recipient := sha256.Sum256([]byte("oxwald-release-recipient/v1\n" + subscription.SessionID.String() + "\n" + subscription.Token))
		err := s.releasePush.Send(ctx, subscription.Token, map[string]string{
			"type": "oxwald_release", "notification_id": saved.ID.String(),
			"app_id": saved.AppID, "version": version, "title": saved.Title,
			"recipient": hex.EncodeToString(recipient[:]),
		})
		if errors.Is(err, fcm.ErrUnregistered) {
			if clearErr := s.store.ClearReleasePushSubscription(ctx, subscription); clearErr != nil {
				slog.Warn("could not retire unregistered release push token", "notification_id", saved.ID)
			}
		} else if err != nil {
			slog.Warn("release push delivery failed", "notification_id", saved.ID)
		}
	}
}
