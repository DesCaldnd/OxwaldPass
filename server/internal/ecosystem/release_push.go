package ecosystem

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"strings"

	webpush "github.com/ergochat/webpush-go/v2"
	"github.com/google/uuid"
)

var unifiedPushTopicPattern = regexp.MustCompile(`^up[A-Za-z0-9_-]{12,62}$`)

// UnifiedPushTopic extracts an ntfy topic from this instance's public endpoint.
// The registered URL is never used as a network destination.
func UnifiedPushTopic(issuer, endpoint string) (string, bool) {
	origin, err := url.Parse(issuer)
	if err != nil || origin.Host == "" || origin.Scheme != "https" {
		return "", false
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.User != nil || parsed.Scheme != "https" ||
		!strings.EqualFold(parsed.Host, origin.Host) || parsed.Fragment != "" ||
		parsed.ForceQuery || (parsed.RawQuery != "" && parsed.RawQuery != "up=1") ||
		parsed.RawPath != "" || strings.Contains(endpoint, "#") {
		return "", false
	}
	topic, ok := strings.CutPrefix(parsed.Path, "/ntfy/")
	return topic, ok && unifiedPushTopicPattern.MatchString(topic)
}

type ReleasePushSubscription struct {
	Topic  string
	P256DH string
	Auth   string
}

type releasePushPayload struct {
	Type           string    `json:"type"`
	NotificationID uuid.UUID `json:"notification_id"`
	AppID          string    `json:"app_id"`
	Version        string    `json:"version"`
	Title          string    `json:"title"`
}

// DeliverStoredReleaseNotification sends the inbox event through the normal
// path and publishes an Android system notification for verified Android releases.
func (s *NotifyService) DeliverStoredReleaseNotification(ctx context.Context, saved NotificationRecord, android bool, version string) {
	s.DeliverStoredNotification(ctx, saved)
	if !android || s.ntfy == nil {
		return
	}
	subscriptions, err := s.store.ListUserReleasePushSubscriptions(ctx, saved.UserID, saved.AppID)
	if err != nil {
		slog.Warn("release push subscriptions unavailable")
		return
	}
	if len(subscriptions) == 0 {
		return
	}
	payload, err := json.Marshal(releasePushPayload{
		Type: "oxwald_release", NotificationID: saved.ID,
		AppID: saved.AppID, Version: version, Title: saved.Title,
	})
	if err != nil {
		return
	}
	for _, subscription := range subscriptions {
		if !unifiedPushTopicPattern.MatchString(subscription.Topic) {
			continue
		}
		keys, err := webpush.DecodeSubscriptionKeys(subscription.Auth, subscription.P256DH)
		if err != nil {
			slog.Warn("release push subscription has invalid encryption keys")
			continue
		}
		ciphertext, err := webpush.EncryptNotification(payload, keys, 2048)
		if err != nil {
			slog.Warn("could not encrypt release push", "notification_id", saved.ID)
			continue
		}
		if err := s.ntfy.publish(ctx, subscription.Topic, ciphertext, "", true); err != nil {
			slog.Warn("release push delivery failed", "notification_id", saved.ID)
		}
	}
}
