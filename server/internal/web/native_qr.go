package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

type NativeQRStart struct {
	DeviceName string `json:"device_name"`
	Challenge  string `json:"challenge"`
	RenderQR   bool   `json:"render_qr"`
}

type NativeQRStarted struct {
	ID             string    `json:"id"`
	ScanToken      string    `json:"scan_token"`
	ExpectedNumber int16     `json:"expected_number"`
	ExpiresAt      time.Time `json:"expires_at"`
	ImagePNG       string    `json:"image_png,omitempty"`
}

type NativeQRDetails struct {
	DeviceName string    `json:"device_name"`
	Choices    []int16   `json:"choices"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type NativeQRScan struct {
	ID        string `json:"id"`
	ScanToken string `json:"scan_token"`
}

type NativeQRApproval struct {
	NativeQRScan
	DeviceID  string `json:"device_id"`
	Number    int16  `json:"number"`
	Approve   bool   `json:"approve"`
	Signature []byte `json:"signature"`
}

type NativeQRPoll struct {
	ID             string `json:"id"`
	Verifier       string `json:"verifier"`
	BrowserSession bool   `json:"browser_session"`
}

type NativeQRStatus struct {
	State  string     `json:"state"`
	Tokens *TokenPair `json:"tokens,omitempty"`
}

type nativeQRBackend interface {
	StartNativeQR(context.Context, NativeQRStart) (*NativeQRStarted, error)
	InspectNativeQR(context.Context, NativeQRScan) (*NativeQRDetails, error)
	ApproveNativeQR(context.Context, string, string, NativeQRApproval) (string, error)
	PollNativeQR(context.Context, NativeQRPoll, string, string) (*NativeQRStatus, error)
}

func (h *Handler) registerNativeQR(mux *http.ServeMux) {
	mux.HandleFunc("POST /pass/api/v1/auth/qr/start", h.handleNativeQRStart)
	mux.HandleFunc("POST /pass/api/v1/auth/qr/inspect", h.handleNativeQRInspect)
	mux.HandleFunc("POST /pass/api/v1/auth/qr/approve", h.handleNativeQRApprove)
	mux.HandleFunc("POST /pass/api/v1/auth/qr/poll", h.handleNativeQRPoll)
	mux.HandleFunc("GET /pass/assets/native-qr.js", h.handleNativeQRScript)
}

func (h *Handler) qrBackend(w http.ResponseWriter) nativeQRBackend {
	w.Header().Set("Cache-Control", "no-store")
	backend, ok := h.deps.Auth.(nativeQRBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "unsupported", "QR login is unavailable")
		return nil
	}
	return backend
}

func (h *Handler) nativeQRApprover(w http.ResponseWriter, r *http.Request) (*User, string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		writeMappedError(w, ErrUnauthorized)
		return nil, "", false
	}
	return h.requireAuthJSON(w, r)
}

func (h *Handler) handleNativeQRStart(w http.ResponseWriter, r *http.Request) {
	backend := h.qrBackend(w)
	if backend == nil {
		return
	}
	var req NativeQRStart
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	result, err := backend.StartNativeQR(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if req.RenderQR {
		query := url.Values{"id": {result.ID}, "token": {result.ScanToken}}
		link := url.URL{Scheme: "oxwald-pass", Host: "qr-login", RawQuery: query.Encode()}
		png, err := qrcode.Encode(link.String(), qrcode.Medium, 180)
		if err != nil {
			writeMappedError(w, err)
			return
		}
		result.ImagePNG = base64.StdEncoding.EncodeToString(png)
	}
	writeJSON(w, http.StatusCreated, result)
}

func (h *Handler) handleNativeQRInspect(w http.ResponseWriter, r *http.Request) {
	backend := h.qrBackend(w)
	if backend == nil {
		return
	}
	if _, _, ok := h.nativeQRApprover(w, r); !ok {
		return
	}
	var req NativeQRScan
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	result, err := backend.InspectNativeQR(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleNativeQRApprove(w http.ResponseWriter, r *http.Request) {
	backend := h.qrBackend(w)
	if backend == nil {
		return
	}
	user, sessionID, ok := h.nativeQRApprover(w, r)
	if !ok {
		return
	}
	var req NativeQRApproval
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	state, err := backend.ApproveNativeQR(r.Context(), user.ID, sessionID, req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, NativeQRStatus{State: state})
}

func (h *Handler) handleNativeQRPoll(w http.ResponseWriter, r *http.Request) {
	backend := h.qrBackend(w)
	if backend == nil {
		return
	}
	var req NativeQRPoll
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	if req.BrowserSession && !h.nativeQRBrowserOrigin(r) {
		writeMappedError(w, ErrForbidden)
		return
	}
	result, err := backend.PollNativeQR(r.Context(), req, clientIP(r), r.UserAgent())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if req.BrowserSession && result.Tokens != nil {
		setSessionCookie(w, r, result.Tokens.AccessToken, result.Tokens.ExpiresIn)
		result.Tokens = nil
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) nativeQRBrowserOrigin(r *http.Request) bool {
	issuer, err := url.Parse(h.deps.IssuerURL)
	return err == nil && issuer.Host != "" && r.Header.Get("Origin") == issuer.Scheme+"://"+issuer.Host
}

func (h *Handler) handleNativeQRScript(w http.ResponseWriter, r *http.Request) {
	script, err := templateFS.ReadFile("templates/native-qr.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(script)
}
