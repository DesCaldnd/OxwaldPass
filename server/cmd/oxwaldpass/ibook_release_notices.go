package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
)

func runReconcileIBookReleaseNotices(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("reconcile-ibook-release-notices requires an existing stable version")
	}
	if _, ok := stableVersion(args[0]); !ok {
		return errors.New("reconcile-ibook-release-notices requires an existing stable version")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	releasePushClient, err := configuredReleasePushClient(ctx, cfg)
	if err != nil {
		return err
	}
	trust, err := apps.ParseReleaseTrust(cfg.AppReleaseTrustJSON)
	if err != nil {
		return err
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	feed := ecosystem.NewNotifyService(ecosystem.NewPGStore(pool),
		ecosystem.WithNtfyClient(ecosystem.NewNtfyClient(cfg.NtfyURL, nil)),
		ecosystem.WithReleasePushClient(releasePushClient))
	svc := apps.NewService(apps.NewPGStore(pool), apps.WithReleaseTrust(trust, nil),
		apps.WithReleaseNoticeDelivery(releaseNoticeDelivery(feed)))
	inserted, err := svc.ReconcileIBookReleaseNotices(ctx, args[0])
	if err != nil {
		return err
	}
	slog.Info("OxwaldIBook release notices reconciled", "version", args[0], "inserted", inserted)
	return nil
}

func releaseNoticeDelivery(notify *ecosystem.NotifyService) func(context.Context, apps.ReleaseNotice) {
	return func(ctx context.Context, notice apps.ReleaseNotice) {
		notify.DeliverStoredReleaseNotification(ctx, ecosystem.NotificationRecord{
			ID: notice.ID, UserID: notice.UserID, AppID: notice.AppID,
			Title: notice.Title, Body: notice.Body, Priority: "NORMAL", CollapseKey: notice.CollapseKey,
			CreatedAt: notice.PublishedAt, DeliveredAt: &notice.PublishedAt,
		}, notice.Platform == idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID, notice.Version)
	}
}
