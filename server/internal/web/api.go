package web

import (
	"net/http"
	"strings"
)

// ==================== Auth JSON API ====================

func (h *Handler) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req LoginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	req.Identifier = strings.TrimSpace(req.Identifier)
	req.TOTPCode = strings.TrimSpace(req.TOTPCode)
	if req.Identifier == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "identifier and password are required")
		return
	}
	req.IP = clientIP(r)
	req.UserAgent = r.UserAgent()

	tokens, err := h.deps.Auth.Login(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}

	setSessionCookie(w, r, tokens.AccessToken, tokens.ExpiresIn)
	writeJSON(w, http.StatusOK, tokens)
}

func (h *Handler) handleAPIRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req RegisterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.InviteCode = strings.TrimSpace(req.InviteCode)
	req.Note = strings.TrimSpace(req.Note)

	if req.Username == "" || req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "username, email, and password are required")
		return
	}

	res, err := h.deps.Auth.Register(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}

	status := http.StatusCreated
	if res.Status == "PENDING_APPROVAL" {
		status = http.StatusAccepted
	}
	if res.Tokens != nil && res.Tokens.AccessToken != "" {
		setSessionCookie(w, r, res.Tokens.AccessToken, res.Tokens.ExpiresIn)
	}
	writeJSON(w, status, res)
}

func (h *Handler) handleAPIRegistrationMode(w http.ResponseWriter, r *http.Request) {
	mode, err := h.deps.Auth.GetRegistrationMode(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode})
}

func (h *Handler) handleAPIChangePassword(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	if err := h.deps.Auth.ChangePassword(r.Context(), user.ID, body.CurrentPassword, body.NewPassword); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAPIChangeEmail(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		Email           string `json:"email"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	if err := h.deps.Auth.ChangeEmail(r.Context(), user.ID, body.CurrentPassword, body.Email); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAPITOTPSetup(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	res, err := h.deps.Auth.SetupTOTP(r.Context(), user.ID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleAPITOTPVerify(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	body.Code = strings.TrimSpace(body.Code)
	if body.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "code is required")
		return
	}
	if err := h.deps.Auth.VerifyTOTP(r.Context(), user.ID, body.Code); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true})
}

func (h *Handler) handleAPITOTPDisable(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeMappedError(w, err)
			return
		}
	}
	if err := h.deps.Auth.DisableTOTP(r.Context(), user.ID, strings.TrimSpace(body.Code)); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// ==================== Sessions JSON API ====================

func (h *Handler) handleAPIBindSessionDevice(w http.ResponseWriter, r *http.Request) {
	user, sessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		DeviceID string `json:"device_id"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	if err := h.deps.Auth.BindSessionDevice(r.Context(), user.ID, sessionID, body.DeviceID); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAPISetReleasePushEndpoint(w http.ResponseWriter, r *http.Request) {
	user, sessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		Endpoint *string `json:"endpoint"`
		P256DH   string  `json:"p256dh"`
		Auth     string  `json:"auth"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	if body.Endpoint == nil {
		writeMappedError(w, ErrInvalidInput)
		return
	}
	if err := h.deps.Auth.SetSessionReleasePushEndpoint(r.Context(), user.ID, sessionID, *body.Endpoint, body.P256DH, body.Auth); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAPIListSessions(w http.ResponseWriter, r *http.Request) {
	user, sessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	sessions, err := h.deps.Auth.ListSessions(r.Context(), user.ID, sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if sessions == nil {
		sessions = []SessionInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (h *Handler) handleAPIRevokeSession(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	targetID := strings.TrimSpace(r.PathValue("id"))
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "session id is required")
		return
	}
	if err := h.deps.Auth.RevokeSession(r.Context(), user.ID, targetID); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": targetID})
}

func (h *Handler) handleAPIRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	user, currentSessionID, ok := h.requireAuthJSON(w, r)
	if !ok {
		return
	}
	var body struct {
		KeepCurrent bool `json:"keep_current"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeMappedError(w, err)
			return
		}
	}
	exceptID := ""
	if body.KeepCurrent {
		exceptID = currentSessionID
	}
	if err := h.deps.Auth.RevokeAllSessions(r.Context(), user.ID, exceptID); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked_all": true})
}

// ==================== Owner-Only Admin JSON API ====================

func (h *Handler) handleAPIAdminGetRegistration(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	mode, err := h.deps.Admin.GetRegistrationMode(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode})
}

func (h *Handler) handleAPIAdminSetRegistration(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	var body struct {
		Mode RegistrationMode `json:"mode"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeMappedError(w, err)
		return
	}
	if !body.Mode.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_input", "mode must be INVITE_ONLY, APPROVAL_QUEUE, or CLOSED")
		return
	}
	if err := h.deps.Admin.SetRegistrationMode(r.Context(), body.Mode); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": body.Mode})
}

func (h *Handler) handleAPIAdminListInvites(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	invites, err := h.deps.Admin.ListInvites(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if invites == nil {
		invites = []Invite{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": invites})
}

func (h *Handler) handleAPIAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireOwnerJSON(w, r)
	if !ok {
		return
	}
	var req CreateInviteRequest
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeMappedError(w, err)
			return
		}
	}
	if req.TargetGroupType == "" {
		req.TargetGroupType = "NONE"
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}
	inv, err := h.deps.Admin.CreateInvite(r.Context(), user.ID, req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

func (h *Handler) handleAPIAdminRevokeInvite(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "invite id is required")
		return
	}
	if err := h.deps.Admin.RevokeInvite(r.Context(), id); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (h *Handler) handleAPIAdminListRequests(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	reqs, err := h.deps.Admin.ListAccessRequests(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if reqs == nil {
		reqs = []AccessRequest{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs})
}

func (h *Handler) handleAPIAdminApproveRequest(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireOwnerJSON(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "request id is required")
		return
	}
	if err := h.deps.Admin.ApproveAccessRequest(r.Context(), user.ID, id); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "APPROVED", "id": id})
}

func (h *Handler) handleAPIAdminRejectRequest(w http.ResponseWriter, r *http.Request) {
	user, _, ok := h.requireOwnerJSON(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "request id is required")
		return
	}
	if err := h.deps.Admin.RejectAccessRequest(r.Context(), user.ID, id); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "REJECTED", "id": id})
}

func (h *Handler) handleAPIAdminListPulseQuotas(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	quotas, err := h.deps.Admin.ListPulseQuotas(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if quotas == nil {
		quotas = []PulseQuota{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"quotas": quotas})
}

func (h *Handler) handleAPIAdminUpdatePulseQuota(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	var req UpdatePulseQuotaRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	if !req.ScopeType.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_input", "scope_type must be GLOBAL, APP, or USER")
		return
	}
	req.ScopeID = strings.TrimSpace(req.ScopeID)
	if req.ScopeType == QuotaScopeGlobal && req.ScopeID == "" {
		req.ScopeID = "*"
	}
	if req.ScopeID == "" || req.MaxBytes <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_input", "scope_id and positive max_bytes are required")
		return
	}
	q, err := h.deps.Admin.UpdatePulseQuota(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, q)
}

func (h *Handler) handleAPIAdminListApps(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	apps, err := h.deps.Admin.ListApps(r.Context())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if apps == nil {
		apps = []AppManifestRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

func (h *Handler) handleAPIAdminUpsertApp(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	var req UpsertAppRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeMappedError(w, err)
		return
	}
	req.AppID = strings.TrimSpace(req.AppID)
	req.Name = strings.TrimSpace(req.Name)
	if req.AppID == "" || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "app_id and name are required")
		return
	}
	if !req.Tier.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_input", "tier must be ECOSYSTEM or EXTERNAL")
		return
	}
	app, err := h.deps.Admin.UpsertApp(r.Context(), req)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, app)
}

func (h *Handler) handleAPIAdminDeleteApp(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.requireOwnerJSON(w, r); !ok {
		return
	}
	appID := strings.TrimSpace(r.PathValue("app_id"))
	if appID == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "app_id is required")
		return
	}
	if err := h.deps.Admin.DeleteApp(r.Context(), appID); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "app_id": appID})
}
