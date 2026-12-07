package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/golang-jwt/jwt/v5"
)

func TestIBookPublisherGitHubIdentityAndRelease(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sourceSHA := strings.Repeat("a", 40)
	release := ibookGitHubRelease{
		SourceSHA: sourceSHA, Version: "1.2.3", BuildNumber: 23, SHA256: strings.Repeat("b", 64),
		DownloadURL: ibookReleaseDownloads + "v1.2.3/" + ibookReleaseAssetName,
	}
	standardClaims := func() githubReleaseClaims {
		return githubReleaseClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: githubActionsIssuer, Subject: ibookPublisherSubject, Audience: jwt.ClaimStrings{ibookPublisherAudience},
				ID: "synthetic-assertion-1", IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			},
			Repository: ibookPublisherRepo, RepositoryID: ibookPublisherRepoID,
			Owner: ibookPublisherOwner, OwnerID: ibookPublisherOwnerID,
			Actor: ibookPublisherOwner, ActorID: ibookPublisherOwnerID, Event: "workflow_dispatch",
			Ref: ibookPublisherRef, RefType: "branch", SHA: sourceSHA, Environment: ibookPublisherEnv,
			Runner: "self-hosted", Workflow: ibookPublisherWorkflow, WorkflowSHA: sourceSHA,
		}
	}
	sign := func(claims githubReleaseClaims, method jwt.SigningMethod, credential any, changeHeader func(map[string]any)) string {
		t.Helper()
		token := jwt.NewWithClaims(method, claims)
		token.Header["kid"] = "fixture-kid"
		if changeHeader != nil {
			changeHeader(token.Header)
		}
		signed, err := token.SignedString(credential)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	jwksRequests, gitHubRequests, claimsCount, publishes := 0, 0, 0, 0
	publishedDigest := "sha256:" + release.SHA256
	tagSource := release.SourceSHA
	tagStatus := http.StatusOK
	transport := releaseFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("assertion reached an upstream request: %s", r.URL.Host)
		}
		switch r.URL.String() {
		case githubActionsKeysURL:
			jwksRequests++
			modulus := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
			return publicationFixtureResponse(http.StatusOK, fmt.Sprintf(`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture-kid","n":%q,"e":"AQAB"}]}`, modulus)), nil
		case ibookGitHubAPI + "/releases/tags/v1.2.3":
			gitHubRequests++
			return publicationFixtureResponse(tagStatus, fmt.Sprintf(`{"tag_name":"v1.2.3","published_at":"2026-01-01T00:00:00Z","assets":[{"name":%q,"state":"uploaded","browser_download_url":%q,"digest":%q}]}`,
				ibookReleaseAssetName, release.DownloadURL, publishedDigest)), nil
		case ibookGitHubAPI + "/commits/tags/v1.2.3":
			gitHubRequests++
			if r.Header.Get("Accept") != "application/vnd.github.sha" {
				t.Fatal("commit contents must be requested as peeled SHA")
			}
			return publicationFixtureResponse(http.StatusOK, tagSource), nil
		default:
			t.Fatalf("unexpected upstream %s", r.URL)
			return nil, nil
		}
	})
	bindings := map[[32]byte][32]byte{}
	client := &http.Client{Transport: transport}
	publisher := &ibookGitHubPublisher{
		client: client,
		keys:   &githubActionsKeys{client: client, now: func() time.Time { return now }},
		claim: func(_ context.Context, key, req [32]byte, _ time.Time) (bool, error) {
			claimsCount++
			if existing, found := bindings[key]; found {
				return existing == req, nil
			}
			bindings[key] = req
			return true, nil
		},
		publish: func(_ context.Context, rel *idv1.AppRelease) (*idv1.AppRelease, error) {
			publishes++
			if rel.GetAppId() != "oxwald.ibook" || rel.GetPlatform() != idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID ||
				len(rel.GetSignatureEd25519()) > 0 {
				t.Fatalf("unexpected publication target %v", rel)
			}
			return rel, nil
		},
	}
	mux := http.NewServeMux()
	publisher.register(mux)
	call := func(path, token string, body any) int {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(data)))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		result := httptest.NewRecorder()
		mux.ServeHTTP(result, req)
		if result.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("release response must not be cached")
		}
		return result.Code
	}
	assertStatus := func(got, expected int) {
		t.Helper()
		if got != expected {
			t.Fatalf("got HTTP %d, want %d", got, expected)
		}
	}
	ok := sign(standardClaims(), jwt.SigningMethodRS256, key, nil)
	assertStatus(call(ibookPublisherPath, "", release), http.StatusUnauthorized)
	assertStatus(call(ibookPublisherPath, sign(standardClaims(), jwt.SigningMethodHS256, []byte("fixture"), nil), release), http.StatusUnauthorized)
	for _, invalid := range []struct {
		name   string
		change func(*githubReleaseClaims)
		status int
	}{
		{"issuer", func(c *githubReleaseClaims) { c.Issuer = "https://example.invalid" }, 401},
		{"audience", func(c *githubReleaseClaims) { c.Audience = jwt.ClaimStrings{"https://example.invalid"} }, 401},
		{"multi-audience", func(c *githubReleaseClaims) { c.Audience = append(c.Audience, "other") }, 401},
		{"expired", func(c *githubReleaseClaims) { c.ExpiresAt = jwt.NewNumericDate(now) }, 401},
		{"no expiry", func(c *githubReleaseClaims) { c.ExpiresAt = nil }, 401},
		{"too long", func(c *githubReleaseClaims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(time.Hour)) }, 401},
		{"future", func(c *githubReleaseClaims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Minute)) }, 401},
		{"wrong subject", func(c *githubReleaseClaims) { c.Subject = "repo:DesCaldnd/OxwaldIBook:environment:android-release" }, 403},
		{"wrong repository", func(c *githubReleaseClaims) { c.RepositoryID = "9" }, 403},
		{"wrong owner", func(c *githubReleaseClaims) { c.OwnerID = "9" }, 403},
		{"wrong actor", func(c *githubReleaseClaims) { c.ActorID = "9" }, 403},
		{"wrong branch", func(c *githubReleaseClaims) { c.Ref = "refs/heads/pr" }, 403},
		{"wrong environment", func(c *githubReleaseClaims) { c.Environment = "regular-ci" }, 403},
		{"wrong workflow", func(c *githubReleaseClaims) { c.Workflow = "different.yml" }, 403},
		{"different reusable job", func(c *githubReleaseClaims) { c.JobWorkflow = "different.yml" }, 403},
		{"wrong workflow commit", func(c *githubReleaseClaims) { c.WorkflowSHA = strings.Repeat("c", 40) }, 403},
		{"untrusted event", func(c *githubReleaseClaims) { c.Event = "pull_request" }, 403},
		{"wrong runner", func(c *githubReleaseClaims) { c.Runner = "github-hosted" }, 403},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			claims := standardClaims()
			invalid.change(&claims)
			assertStatus(call(ibookPublisherPath, sign(claims, jwt.SigningMethodRS256, key, nil), release), invalid.status)
		})
	}
	assertStatus(call(ibookPublisherPath, sign(standardClaims(), jwt.SigningMethodRS256, key,
		func(header map[string]any) { header["jku"] = "https://example.invalid" }), release), 401)
	assertStatus(call(ibookPublisherPath, sign(standardClaims(), jwt.SigningMethodRS256, key,
		func(header map[string]any) { header["kid"] = "unrecognized-kid" }), release), 401)
	assertStatus(call(ibookPublisherVerifyPath, ok, map[string]string{"sourceSha": sourceSHA}), 204)
	publisher.checkCatalog = func(context.Context) error { return errPlayerAndroidCatalog }
	assertStatus(call(ibookPublisherVerifyPath, ok, map[string]string{"sourceSha": sourceSHA}), 409)
	publisher.checkCatalog = func(context.Context) error { return errors.New("fixture storage failure") }
	assertStatus(call(ibookPublisherVerifyPath, ok, map[string]string{"sourceSha": sourceSHA}), 503)
	publisher.checkCatalog = nil
	assertStatus(call(ibookPublisherVerifyPath, ok, map[string]string{"sourceSha": sourceSHA, "appId": "foreign"}), 400)
	edited := release
	edited.SourceSHA = strings.Repeat("c", 40)
	assertStatus(call(ibookPublisherPath, ok, edited), 400)
	if publishes != 0 || claimsCount != 0 || gitHubRequests != 0 || jwksRequests != 1 {
		t.Fatalf("invalid requests and proof triggered publication or defeated cache")
	}
	tagStatus = http.StatusNotFound
	assertStatus(call(ibookPublisherPath, ok, release), 503)
	tagStatus = http.StatusOK
	publishedDigest = "sha256:" + strings.Repeat("c", 64)
	assertStatus(call(ibookPublisherPath, ok, release), 409)
	publishedDigest = "sha256:" + release.SHA256
	tagSource = strings.Repeat("d", 40)
	assertStatus(call(ibookPublisherPath, ok, release), 409)
	tagSource = sourceSHA
	assertStatus(call(ibookPublisherPath, ok, release), 200)
	push := standardClaims()
	push.Event = "push"
	push.JobWorkflow = ibookPublisherWorkflow
	assertStatus(call(ibookPublisherPath, sign(push, jwt.SigningMethodRS256, key, nil), release), 200)
	edited = release
	edited.Changelog = "different content"
	assertStatus(call(ibookPublisherPath, ok, edited), 409)
	now = now.Add(5 * time.Minute)
	assertStatus(call(ibookPublisherPath, ok, release), 401)
	if publishes != 2 || len(bindings) != 1 {
		t.Fatalf("publication did not preserve idempotent retry: publishes=%d bindings=%d", publishes, len(bindings))
	}
}

func TestGitHubReleaseAssertionBindingPostgres(t *testing.T) {
	pool := openTestPostgres(t, "release_assertion_test_")
	publisher := newIBookGitHubPublisher(pool, nil)
	token := sha256.Sum256([]byte("test identifier"))
	body := sha256.Sum256([]byte("canonical release body"))
	expiry := time.Now().Add(time.Minute)
	for _, test := range []struct {
		body [32]byte
		want bool
	}{
		{body, true},
		{body, true},
		{sha256.Sum256([]byte("different release body")), false},
	} {
		allowed, err := publisher.claim(t.Context(), token, test.body, expiry)
		if err != nil || allowed != test.want {
			t.Fatalf("release assertion allowed=%v want=%v err=%v", allowed, test.want, err)
		}
	}
}

func TestGitHubActionsKeyCacheRefreshesAndExpires(t *testing.T) {
	first, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	current := first
	id, requests, statusCode := "first-key", 0, http.StatusOK
	client := &http.Client{Transport: releaseFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != githubActionsKeysURL {
			t.Fatalf("unexpected key source %s", r.URL)
		}
		requests++
		return publicationFixtureResponse(statusCode, fmt.Sprintf(`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":%q,"n":%q,"e":"AQAB"}]}`,
			id, base64.RawURLEncoding.EncodeToString(current.N.Bytes()))), nil
	})}
	keys := &githubActionsKeys{client: client, now: func() time.Time { return now }}
	if got, err := keys.key(t.Context(), id); err != nil || !got.Equal(&first.PublicKey) || requests != 1 {
		t.Fatalf("initial issuer key not loaded: %v", err)
	}
	if _, err := keys.key(t.Context(), "unknown-key"); err != errGitHubReleaseAuth || requests != 1 {
		t.Fatalf("arbitrary key ID bypassed refresh floor: %v", err)
	}
	current, id = second, "second-key"
	now = now.Add(githubJWKSRefreshFloor)
	if got, err := keys.key(t.Context(), id); err != nil || !got.Equal(&second.PublicKey) || requests != 2 {
		t.Fatalf("rotated issuer key not loaded: %v", err)
	}
	if _, err := keys.key(t.Context(), "first-key"); err != errGitHubReleaseAuth {
		t.Fatalf("removed key retained after refresh: %v", err)
	}
	now = now.Add(githubJWKSRefreshPeriod)
	statusCode = http.StatusServiceUnavailable
	if _, err := keys.key(t.Context(), id); err != errGitHubUnavailable || requests != 3 {
		t.Fatalf("expired keys accepted after issuer outage: %v", err)
	}
}

func publicationFixtureResponse(code int, data string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(data))}
}
