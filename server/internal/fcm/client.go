package fcm

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

const (
	tokenURL       = "https://oauth2.googleapis.com/token"
	messagingScope = "https://www.googleapis.com/auth/firebase.messaging"
	fcmErrorType   = "type.googleapis.com/google.firebase.fcm.v1.FcmError"
)

var (
	// ErrUnregistered is returned only for the explicit FCM token error.
	ErrUnregistered  = errors.New("FCM registration token is no longer registered")
	projectIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// Client sends Firebase Cloud Messaging HTTP v1 data messages.
type Client struct {
	endpoint   string
	httpClient *http.Client
}

type serviceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
}

// NewClient loads the configured service account key and keeps short-lived
// OAuth tokens in memory. Only the canonical Google token endpoint is used.
func NewClient(ctx context.Context, projectID, credentialsFile string) (*Client, error) {
	if !projectIDPattern.MatchString(projectID) {
		return nil, errors.New("invalid FIREBASE_PROJECT_ID")
	}
	file, err := os.Open(credentialsFile)
	if err != nil {
		return nil, errors.New("could not open Firebase service account file")
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil || len(content) > 64*1024 {
		return nil, errors.New("could not read Firebase service account file")
	}
	var account serviceAccount
	if err := json.Unmarshal(content, &account); err != nil || account.Type != "service_account" ||
		account.ProjectID != projectID || account.ClientEmail == "" {
		return nil, errors.New("invalid Firebase service account for configured project")
	}
	block, _ := pem.Decode([]byte(account.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("invalid Firebase service account private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	rsaKey, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok || rsaKey.N.BitLen() < 2048 {
		return nil, errors.New("invalid Firebase service account private key")
	}
	baseClient := &http.Client{
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, baseClient)
	jwtConfig := jwt.Config{
		Email: account.ClientEmail, PrivateKey: []byte(account.PrivateKey), PrivateKeyID: account.PrivateKeyID,
		Scopes: []string{messagingScope}, TokenURL: tokenURL,
	}
	httpClient := jwtConfig.Client(ctx)
	httpClient.Timeout = 8 * time.Second
	httpClient.CheckRedirect = baseClient.CheckRedirect
	return &Client{
		endpoint:   "https://fcm.googleapis.com/v1/projects/" + projectID + "/messages:send",
		httpClient: httpClient,
	}, nil
}

// Send requests a short-lived high-priority message for a system notification.
func (c *Client) Send(ctx context.Context, token string, data map[string]string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	body, err := json.Marshal(map[string]any{
		"message": map[string]any{
			"token":   token,
			"data":    data,
			"android": map[string]string{"priority": "high", "ttl": "86400s"},
		},
	})
	if err != nil {
		return errors.New("could not encode FCM notification")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("could not prepare FCM request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		// OAuth or transport errors may contain arbitrary credential endpoint output.
		return errors.New("could not send FCM notification")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound && isUnregistered(resp.Body) {
		return ErrUnregistered
	}
	return fmt.Errorf("FCM returned HTTP %d", resp.StatusCode)
}

func isUnregistered(body io.Reader) bool {
	var response struct {
		Error struct {
			Details []struct {
				Type      string `json:"@type"`
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 32*1024)).Decode(&response); err != nil {
		return false
	}
	for _, detail := range response.Error.Details {
		if detail.Type == fcmErrorType && detail.ErrorCode == "UNREGISTERED" {
			return true
		}
	}
	return false
}
