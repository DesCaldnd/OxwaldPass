package web

import (
	"context"
	"net/http"
	"time"
)

// VaultAppUsage gives the hub storage totals without exposing any vault slots.
type VaultAppUsage struct {
	AppID     string    `json:"app_id"`
	Name      string    `json:"name"`
	UsedBytes int64     `json:"used_bytes"`
	BlobCount int64     `json:"blob_count"`
	UpdatedAt time.Time `json:"updated_at"`
}

type VaultUsage struct {
	UsedBytes  int64           `json:"used_bytes"`
	QuotaBytes int64           `json:"quota_bytes"`
	Apps       []VaultAppUsage `json:"apps"`
}

type VaultUsageBackend interface {
	VaultUsage(ctx context.Context, userID string) (VaultUsage, error)
}

func (h *Handler) handleAPIVaultUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The native and web hub use the first-party session accepted by AuthBackend.
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	usage, err := h.deps.VaultUsage.VaultUsage(r.Context(), user.ID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, usage)
}
