package main

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
)

func announcePassAndroidRelease(ctx context.Context, store *apps.PGStore, notify *ecosystem.NotifyService) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: releaseDownloadRedirect}

	for {
		image, err := latestReleaseImage(ctx, client)
		if err == nil {
			if image == nil || image.Version != releaseVersion || image.Revision != releaseRevision || !image.androidPublished {
				return
			}
			var notices []apps.ReleaseNotice
			notices, err = store.RecordPassAndroidReleaseNotices(ctx, image.Version)
			if err == nil {
				deliver := releaseNoticeDelivery(notify)
				for _, notice := range notices {
					deliver(ctx, notice)
				}
				return
			}
		}

		select {
		case <-ctx.Done():
			slog.Warn("OxwaldPass release announcement failed", "version", releaseVersion, "error", err)
			return
		case <-time.After(5 * time.Second):
		}
	}
}
