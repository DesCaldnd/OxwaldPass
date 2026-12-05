package ecosystem

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/DesCaldnd/OxwaldPass/server/internal/fcm"
	"github.com/google/uuid"
)

type fakeReleasePushClient func(context.Context, string, map[string]string) error

func (f fakeReleasePushClient) Send(ctx context.Context, token string, data map[string]string) error {
	return f(ctx, token, data)
}

func TestReleasePushOnlyUsesRegisteredAndroidSessions(t *testing.T) {
	store := newMemEcoStore()
	userID := uuid.New()
	current := ReleasePushSubscription{
		SessionID: uuid.MustParse("00000000-0000-4000-8000-000000000001"), Token: "fcm:good",
	}
	expired := ReleasePushSubscription{SessionID: uuid.New(), Token: "fcm:expired"}
	temporary := ReleasePushSubscription{SessionID: uuid.New(), Token: "fcm:temporary"}
	store.releasePushSubscriptions[userID] = []ReleasePushSubscription{current, expired, temporary}
	store.releasePushSubscriptions[uuid.New()] = []ReleasePushSubscription{{SessionID: uuid.New(), Token: "fcm:other"}}
	notice := NotificationRecord{
		ID: uuid.New(), UserID: userID, AppID: "oxwald.ibook", Priority: "NORMAL",
		Title: "Доступно обновление OxwaldIBook", Body: "Do not send inbox data to FCM",
	}

	releaseSends := 0
	client := fakeReleasePushClient(func(_ context.Context, token string, data map[string]string) error {
		releaseSends++
		switch token {
		case current.Token:
			want := map[string]string{
				"type": "oxwald_release", "notification_id": notice.ID.String(),
				"app_id": notice.AppID, "version": "1.2.2", "title": notice.Title,
				"recipient": "489808627334acf016d64e02d274bf5d9f59371c042fdab7722e296b04fb7d21",
			}
			if !maps.Equal(data, want) {
				t.Errorf("got %+v, want %+v", data, want)
			}
		case expired.Token:
			return fcm.ErrUnregistered
		case temporary.Token:
			return errors.New("HTTP 503")
		default:
			t.Errorf("push sent to unexpected session %q", token)
		}
		return nil
	})
	svc := NewNotifyService(store, WithReleasePushClient(client))
	svc.DeliverStoredNotification(t.Context(), notice)
	svc.DeliverStoredReleaseNotification(t.Context(), notice, false, "1.2.2")
	if releaseSends != 0 {
		t.Errorf("sent %d pushes for non-Android or ordinary notifications", releaseSends)
	}
	svc.DeliverStoredReleaseNotification(t.Context(), notice, true, "1.2.2")
	if releaseSends != 3 {
		t.Errorf("got %d release pushes", releaseSends)
	}
	if subs, _ := store.ListUserReleasePushSubscriptions(t.Context(), userID, notice.AppID); len(subs) != 2 || subs[0] != current || subs[1] != temporary {
		t.Error("only the unregistered token must be removed")
	}
}
