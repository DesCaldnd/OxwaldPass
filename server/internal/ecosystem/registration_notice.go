package ecosystem

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
)

const (
	RegistrationApproveAction = "oxwaldpass.registration.approve"
	RegistrationRejectAction  = "oxwaldpass.registration.reject"
)

type RegistrationReviewPayload struct {
	RequestID uuid.UUID `json:"request_id"`
}

func IsRegistrationReviewAction(actionID string) bool {
	return actionID == RegistrationApproveAction || actionID == RegistrationRejectAction
}

// NotifyRegistrationOwner adds the server-issued review actions to the owner's feed.
func (s *NotifyService) NotifyRegistrationOwner(ctx context.Context, ownerID, requestID uuid.UUID, appID, username string) error {
	payload, err := json.Marshal(RegistrationReviewPayload{RequestID: requestID})
	if err != nil {
		return err
	}
	_, err = s.publishNotification(ctx, NotificationRecord{
		UserID:      ownerID,
		AppID:       appID,
		Title:       "Заявка на регистрацию",
		Body:        fmt.Sprintf("Пользователь %s запрашивает доступ к OxwaldPass.", username),
		Priority:    "HIGH",
		CollapseKey: "registration-request:" + requestID.String(),
		Actions: []ActionButtonRecord{
			{ID: "approve", Label: "Одобрить", TargetAppID: appID, ActionID: RegistrationApproveAction, PayloadJSON: string(payload)},
			{ID: "reject", Label: "Отклонить", TargetAppID: appID, ActionID: RegistrationRejectAction, PayloadJSON: string(payload)},
		},
	})
	return err
}
