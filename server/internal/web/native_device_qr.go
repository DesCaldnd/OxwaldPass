package web

import (
	"context"
	"net/http"
)

type NativeDeviceQRInfo struct {
	DeviceAuthInfo
	ProofChallenge string `json:"proof_challenge"`
}

type NativeDeviceQRDecision struct {
	UserCode       string `json:"user_code"`
	ClientID       string `json:"client_id"`
	ProofChallenge string `json:"proof_challenge"`
	DeviceID       string `json:"device_id"`
	Approve        bool   `json:"approve"`
	Signature      []byte `json:"signature"`
}

type NativeDeviceQRBackend interface {
	InspectNativeDeviceQR(context.Context, string, string) (*NativeDeviceQRInfo, error)
	DecideNativeDeviceQR(context.Context, string, string, NativeDeviceQRDecision) (string, error)
}

func (h *Handler) registerNativeDeviceQR(mux *http.ServeMux) {
	backend, ok := h.deps.Auth.(NativeDeviceQRBackend)
	if !ok {
		return
	}
	mux.HandleFunc("POST /pass/api/v1/auth/device/qr/inspect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, _, ok := h.requireAuthJSON(w, r); !ok {
			return
		}
		var input struct {
			UserCode       string `json:"user_code"`
			ProofChallenge string `json:"proof_challenge"`
		}
		if err := decodeJSON(w, r, &input); err != nil {
			writeMappedError(w, err)
			return
		}
		result, err := backend.InspectNativeDeviceQR(r.Context(), input.UserCode, input.ProofChallenge)
		if err != nil {
			writeDeviceLoginError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("POST /pass/api/v1/auth/device/qr/approve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		user, sessionID, ok := h.requireAuthJSON(w, r)
		if !ok {
			return
		}
		var input NativeDeviceQRDecision
		if err := decodeJSON(w, r, &input); err != nil {
			writeMappedError(w, err)
			return
		}
		state, err := backend.DecideNativeDeviceQR(r.Context(), user.ID, sessionID, input)
		if err != nil {
			writeDeviceLoginError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"state": state})
	})
}
