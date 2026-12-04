package ecosystem

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRegistrationReviewNotification(t *testing.T) {
	const appID = "oxwald-pass"
	store := newMemEcoStore()
	ownerID, requestID := uuid.New(), uuid.New()
	var dispatches []ActionDispatch
	service := NewNotifyService(store, WithNotifyActionDispatcher(func(_ context.Context, action ActionDispatch) error {
		dispatches = append(dispatches, action)
		if action.ActionID == RegistrationRejectAction {
			return status.Error(codes.FailedPrecondition, "already reviewed")
		}
		return nil
	}))
	ownerIdentity := Caller{UserID: ownerID, AppID: appID, Tier: TierEcosystem, IsOwner: true}
	owner := WithCaller(context.Background(), ownerIdentity)
	member := WithCaller(context.Background(), Caller{UserID: uuid.New(), AppID: "other", Tier: TierEcosystem})

	_, err := service.PushNotification(member, &ecosystemv1.PushNotificationRequest{
		AppId: appID, UserId: ownerID.String(), Title: "forged",
		ActionButtons: []*ecosystemv1.NotificationActionButton{
			{Id: "approve", ActionId: RegistrationApproveAction},
		},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected forged action to be rejected, got %v", err)
	}
	if err := service.NotifyRegistrationOwner(context.Background(), ownerID, requestID, appID, "candidate"); err != nil {
		t.Fatal(err)
	}
	notices, err := store.ListNotificationsSince(owner, ownerID, time.Time{}, []string{appID})
	if err != nil || len(notices) != 1 {
		t.Fatalf("expected one persisted owner notice, got %v, %v", notices, err)
	}
	record := notices[0]
	if len(record.Actions) != 2 || record.Actions[0].Label != "Одобрить" || record.Actions[1].Label != "Отклонить" {
		t.Fatalf("unexpected review buttons: %v", record.Actions)
	}
	visible := notificationToProto(record)
	ownerFeed := notificationSubscriber{caller: ownerIdentity}
	otherAppFeed := notificationSubscriber{caller: Caller{UserID: ownerID, AppID: "other", IsOwner: true}}
	memberFeed := notificationSubscriber{caller: Caller{UserID: ownerID, AppID: appID}}
	if !ownerFeed.allows(visible) || otherAppFeed.allows(visible) || memberFeed.allows(visible) {
		t.Fatal("review notice must only be visible in the first-party owner feed")
	}
	review := &ecosystemv1.ExecuteNotificationActionRequest{
		NotificationId: record.ID.String(), ButtonId: "approve",
	}
	if _, err := service.ExecuteNotificationAction(member, review); status.Code(err) != codes.NotFound {
		t.Fatalf("expected another user's notification to be inaccessible, got %v", err)
	}
	review.ButtonId = "reject"
	if _, err := service.ExecuteNotificationAction(owner, review); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected the dispatcher status to reach the client, got %v", err)
	}
	stillUnread, err := store.GetNotification(owner, ownerID, record.ID)
	if err != nil || stillUnread.ReadAt != nil {
		t.Fatalf("failed action acknowledged notice: %v, %v", stillUnread.ReadAt, err)
	}

	review.ButtonId = "approve"
	response, err := service.ExecuteNotificationAction(owner, review)
	if err != nil || !response.GetDispatched() {
		t.Fatalf("approval did not dispatch: %v, %v", response, err)
	}
	if len(dispatches) != 2 || dispatches[1].NotificationID != record.ID || dispatches[1].UserID != ownerID {
		t.Fatalf("wrong dispatch origin: %v", dispatches)
	}
	var payload RegistrationReviewPayload
	if err := json.Unmarshal([]byte(dispatches[1].PayloadJSON), &payload); err != nil || payload.RequestID != requestID {
		t.Fatalf("wrong review payload: %v, %v", payload, err)
	}
	acknowledged, err := store.GetNotification(owner, ownerID, record.ID)
	if err != nil || acknowledged.ReadAt == nil {
		t.Fatalf("successful action did not acknowledge notice: %v, %v", acknowledged.ReadAt, err)
	}
}
