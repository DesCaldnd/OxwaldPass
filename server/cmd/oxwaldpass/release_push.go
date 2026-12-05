package main

import (
	"context"

	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	webpush "github.com/ergochat/webpush-go/v2"
)

func (a *webAdapter) SetSessionReleasePushEndpoint(ctx context.Context, userID, sessionID, endpoint, p256dh, auth string) error {
	var topic string
	if endpoint != "" {
		var ok bool
		topic, ok = ecosystem.UnifiedPushTopic(a.cfg.IssuerURL, endpoint)
		if !ok {
			return web.ErrInvalidInput
		}
		if _, err := webpush.DecodeSubscriptionKeys(auth, p256dh); err != nil {
			return web.ErrInvalidInput
		}
	} else if p256dh != "" || auth != "" {
		return web.ErrInvalidInput
	}
	tag, err := a.pool.Exec(ctx, `
		UPDATE sessions AS s
		SET release_push_topic = $4, release_push_p256dh = $5, release_push_auth = $6
		FROM devices AS d
		WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $3
		  AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
		  AND d.id = s.device_id AND d.user_id = s.user_id
		  AND d.platform = 'ANDROID' AND d.revoked_at IS NULL
	`, sessionID, userID, builtinPassAppID, topic, p256dh, auth)
	if err == nil && tag.RowsAffected() == 0 {
		return web.ErrForbidden
	}
	return err
}
