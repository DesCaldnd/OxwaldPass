package main

import (
	"context"

	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/fcm"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
)

func configuredReleasePushClient(ctx context.Context, cfg config.Config) (ecosystem.ReleasePushClient, error) {
	if cfg.FirebaseProjectID == "" {
		return nil, nil
	}
	client, err := fcm.NewClient(ctx, cfg.FirebaseProjectID, cfg.FirebaseCredentialsFile)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (a *webAdapter) SetSessionReleasePushToken(ctx context.Context, userID, sessionID, token string) error {
	if len(token) > 4096 {
		return web.ErrInvalidInput
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '!' || token[i] > '~' {
			return web.ErrInvalidInput
		}
	}
	if token != "" && a.cfg.FirebaseProjectID == "" {
		return web.ErrUnavailable
	}
	tag, err := a.pool.Exec(ctx, `
		UPDATE sessions AS s SET release_fcm_token = $4
		FROM devices AS d
		WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $3
		  AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
		  AND d.id = s.device_id AND d.user_id = s.user_id
		  AND d.platform = 'ANDROID' AND d.revoked_at IS NULL
	`, sessionID, userID, builtinPassAppID, token)
	if err == nil && tag.RowsAffected() == 0 {
		return web.ErrForbidden
	}
	return err
}
