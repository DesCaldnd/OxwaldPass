package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type loginPageData struct {
	Title      string
	Layout     string
	ActiveNav  string
	User       *User
	Next       string
	Identifier string
	Error      string
}

type registerPageData struct {
	Title       string
	Layout      string
	ActiveNav   string
	User        *User
	Mode        RegistrationMode
	InviteCode  string
	Username    string
	DisplayName string
	Email       string
	Note        string
	Error       string
	Success     string
}

type consentPageData struct {
	Title     string
	Layout    string
	ActiveNav string
	User      *User
	Challenge *ConsentChallenge
	Error     string
}

type devicePageData struct {
	Title     string
	Layout    string
	ActiveNav string
	User      *User
	UserCode  string
	Device    *DeviceAuthInfo
	Error     string
	Success   string
}

type adminPageData struct {
	Title            string
	Layout           string
	ActiveNav        string
	User             *User
	RegistrationMode RegistrationMode
	Invites          []Invite
	AccessRequests   []AccessRequest
	Quotas           []PulseQuota
	Apps             []AppManifestRecord
}

type pulsePageData struct {
	Title     string
	Layout    string
	ActiveNav string
	User      *User
	Period    string
	Dashboard *PulseDashboard
}

func (h *Handler) handlePassHome(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target := "/pass/login"
	if _, _, err := h.authenticate(r); err == nil {
		target = "/pulse"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	data := loginPageData{
		Title:  "Вход",
		Layout: "auth",
		Next:   safeNextURL(r.URL.Query().Get("next"), "/pulse"),
	}
	h.renderHTML(w, http.StatusOK, "login.html", data)
}

func (h *Handler) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	identifier := strings.TrimSpace(r.FormValue("identifier"))
	password := r.FormValue("password")
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))
	next := safeNextURL(r.FormValue("next"), "/pulse")

	tokens, err := h.deps.Auth.Login(r.Context(), LoginRequest{
		Identifier: identifier,
		Password:   password,
		TOTPCode:   totpCode,
		IP:         clientIP(r),
		UserAgent:  r.UserAgent(),
	})
	if err != nil {
		h.renderHTML(w, http.StatusUnauthorized, "login.html", loginPageData{
			Title:      "Вход",
			Layout:     "auth",
			Next:       next,
			Identifier: identifier,
			Error:      err.Error(),
		})
		return
	}

	setSessionCookie(w, r, tokens.AccessToken, tokens.ExpiresIn)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *Handler) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	mode, err := h.deps.Auth.GetRegistrationMode(r.Context())
	if err != nil {
		http.Error(w, "failed to load registration mode", http.StatusInternalServerError)
		return
	}
	inviteCode := strings.TrimSpace(r.URL.Query().Get("code"))
	if inviteCode == "" {
		inviteCode = strings.TrimSpace(r.URL.Query().Get("invite"))
	}
	h.renderHTML(w, http.StatusOK, "register.html", registerPageData{
		Title:      "Регистрация",
		Layout:     "auth",
		Mode:       mode,
		InviteCode: inviteCode,
	})
}

func (h *Handler) handleRegisterForm(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	mode, err := h.deps.Auth.GetRegistrationMode(r.Context())
	if err != nil {
		http.Error(w, "failed to load registration mode", http.StatusInternalServerError)
		return
	}

	req := RegisterRequest{
		Username:    strings.TrimSpace(r.FormValue("username")),
		Email:       strings.TrimSpace(r.FormValue("email")),
		DisplayName: strings.TrimSpace(r.FormValue("display_name")),
		Password:    r.FormValue("password"),
		InviteCode:  strings.TrimSpace(r.FormValue("invite_code")),
		Note:        strings.TrimSpace(r.FormValue("note")),
	}
	res, err := h.deps.Auth.Register(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if err == ErrRegistrationClosed {
			status = http.StatusForbidden
		}
		h.renderHTML(w, status, "register.html", registerPageData{
			Title:       "Регистрация",
			Layout:      "auth",
			Mode:        mode,
			InviteCode:  req.InviteCode,
			Username:    req.Username,
			DisplayName: req.DisplayName,
			Email:       req.Email,
			Note:        req.Note,
			Error:       err.Error(),
		})
		return
	}

	if res.Tokens != nil && res.Tokens.AccessToken != "" {
		setSessionCookie(w, r, res.Tokens.AccessToken, res.Tokens.ExpiresIn)
		http.Redirect(w, r, "/pulse", http.StatusSeeOther)
		return
	}

	msg := res.Message
	if msg == "" {
		msg = "Заявка отправлена и ожидает одобрения владельца."
	}
	h.renderHTML(w, http.StatusOK, "register.html", registerPageData{
		Title:   "Регистрация",
		Layout:  "auth",
		Mode:    mode,
		Success: msg,
	})
}

func (h *Handler) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge"))
	if challengeID == "" {
		http.Error(w, "missing consent challenge", http.StatusBadRequest)
		return
	}

	ch, err := h.deps.Auth.GetConsentChallenge(r.Context(), challengeID)
	if err != nil {
		http.Error(w, "invalid consent challenge", http.StatusNotFound)
		return
	}

	h.renderHTML(w, http.StatusOK, "consent.html", consentPageData{
		Title:     "Согласие OAuth",
		Layout:    "auth",
		User:      user,
		Challenge: ch,
	})
}

func (h *Handler) handleConsentSubmit(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login", http.StatusFound)
		return
	}

	_ = r.ParseForm()
	challengeID := strings.TrimSpace(r.FormValue("challenge"))
	approved := r.FormValue("decision") == "approve"
	grantedScopes := r.Form["scopes"]

	redirectURL, err := h.deps.Auth.SubmitConsent(r.Context(), ConsentDecision{
		ChallengeID:   challengeID,
		UserID:        user.ID,
		Approved:      approved,
		GrantedScopes: grantedScopes,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

var devicePasskeyUserCode = regexp.MustCompile("^[A-Z0-9]{4}-[A-Z0-9]{4}$")

func (h *Handler) handleDevicePasskeyPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	codes := r.URL.Query()["user_code"]
	if len(codes) != 1 || !devicePasskeyUserCode.MatchString(strings.ToUpper(codes[0])) {
		http.Error(w, "invalid device confirmation code", http.StatusBadRequest)
		return
	}
	h.renderHTML(w, http.StatusOK, "device_passkey.html", loginPageData{
		Title:  "Вход с ключом доступа",
		Layout: "auth",
		Next:   "/pass/device?user_code=" + url.QueryEscape(strings.ToUpper(codes[0])),
	})
}

func (h *Handler) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	userCode := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("user_code")))
	data := devicePageData{
		Title:     "Подтверждение устройства",
		Layout:    "auth",
		ActiveNav: "device",
		User:      user,
		UserCode:  userCode,
	}

	if userCode != "" {
		dev, lookupErr := h.deps.Auth.LookupDeviceCode(r.Context(), userCode)
		if lookupErr != nil {
			data.Error = lookupErr.Error()
		} else {
			data.Device = dev
		}
	}

	h.renderHTML(w, http.StatusOK, "device.html", data)
}

func (h *Handler) handleDeviceSubmit(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login?next=/pass/device", http.StatusFound)
		return
	}

	_ = r.ParseForm()
	userCode := strings.ToUpper(strings.TrimSpace(r.FormValue("user_code")))
	approve := r.FormValue("decision") == "approve"

	data := devicePageData{
		Title:     "Подтверждение устройства",
		Layout:    "auth",
		ActiveNav: "device",
		User:      user,
		UserCode:  userCode,
	}

	if err := h.deps.Auth.ApproveDeviceCode(r.Context(), user.ID, userCode, approve); err != nil {
		data.Error = err.Error()
		h.renderHTML(w, http.StatusBadRequest, "device.html", data)
		return
	}

	if approve {
		data.Success = "Устройство подтверждено. Можно вернуться на экран устройства."
	} else {
		data.Success = "Запрос устройства отклонён."
	}
	data.UserCode = ""
	h.renderHTML(w, http.StatusOK, "device.html", data)
}

func (h *Handler) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login?next=/pass/admin", http.StatusFound)
		return
	}
	if !user.IsOwner {
		http.Error(w, "forbidden: owner access required", http.StatusForbidden)
		return
	}

	ctx := r.Context()
	mode, err := h.deps.Admin.GetRegistrationMode(ctx)
	if err != nil {
		http.Error(w, "failed to load registration mode", http.StatusInternalServerError)
		return
	}
	invites, err := h.deps.Admin.ListInvites(ctx)
	if err != nil {
		http.Error(w, "failed to load invites", http.StatusInternalServerError)
		return
	}
	requests, err := h.deps.Admin.ListAccessRequests(ctx)
	if err != nil {
		http.Error(w, "failed to load access requests", http.StatusInternalServerError)
		return
	}
	quotas, err := h.deps.Admin.ListPulseQuotas(ctx)
	if err != nil {
		http.Error(w, "failed to load pulse quotas", http.StatusInternalServerError)
		return
	}
	apps, err := h.deps.Admin.ListApps(ctx)
	if err != nil {
		http.Error(w, "failed to load apps", http.StatusInternalServerError)
		return
	}

	h.renderHTML(w, http.StatusOK, "admin.html", adminPageData{
		Title:            "Админка",
		Layout:           "app",
		ActiveNav:        "admin",
		User:             user,
		RegistrationMode: mode,
		Invites:          invites,
		AccessRequests:   requests,
		Quotas:           quotas,
		Apps:             apps,
	})
}

func (h *Handler) handlePulsePage(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.authenticate(r)
	if err != nil || user == nil {
		http.Redirect(w, r, "/pass/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	period := strings.TrimSpace(r.URL.Query().Get("period"))
	switch period {
	case "week", "month", "year":
	default:
		period = "week"
	}

	dash, err := h.deps.Pulse.GetDashboard(r.Context(), user.ID, period)
	if err != nil {
		http.Error(w, "failed to load pulse dashboard", http.StatusInternalServerError)
		return
	}
	if dash == nil {
		dash = &PulseDashboard{Period: period, ContextLabel: "Личное"}
	}

	h.renderHTML(w, http.StatusOK, "pulse.html", pulsePageData{
		Title:     "OxwaldPulse",
		Layout:    "app",
		ActiveNav: "pulse",
		User:      user,
		Period:    period,
		Dashboard: dash,
	})
}
