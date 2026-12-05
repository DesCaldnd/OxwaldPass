package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
)

type releaseRoundTripper func(*http.Request) (*http.Response, error)

func (f releaseRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func releaseTestResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func TestLatestReleaseImage(t *testing.T) {
	const tag = "v0.1.10"
	assetURL := releaseDownloads + "/" + tag + "/" + releaseAssetName
	revision := strings.Repeat("a", 40)
	digest := "sha256:" + strings.Repeat("b", 64)
	imageJSON := fmt.Sprintf(`{"version":"0.1.10","revision":%q,"digest":%q}`, revision, digest)
	checksum := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(imageJSON)))
	asset := fmt.Sprintf(`{"name":%q,"state":"uploaded","browser_download_url":%q,"digest":%q}`, releaseAssetName, assetURL, checksum)
	releaseJSON := fmt.Sprintf(`{"tag_name":%q,"published_at":"2026-12-01T10:00:00Z","assets":[%s]}`, tag, asset)
	withoutChecksum := strings.ReplaceAll(releaseJSON, checksum, "")
	androidURL := releaseDownloads + "/" + tag + "/OxwaldPass-android.apk"
	androidAsset := fmt.Sprintf(`{"name":"OxwaldPass-android.apk","state":"uploaded","size":1000,"browser_download_url":%q}`, androidURL)
	androidRelease := strings.Replace(releaseJSON, asset, asset+","+androidAsset, 1)

	tests := []struct {
		name        string
		releaseJSON string
		imageJSON   string
		commit      string
		wantErr     string
		wantImage   bool
		wantAndroid bool
	}{
		{name: "stable", releaseJSON: releaseJSON, imageJSON: imageJSON, commit: revision, wantImage: true},
		{name: "stable with Android", releaseJSON: androidRelease, imageJSON: imageJSON, commit: revision, wantImage: true, wantAndroid: true},
		{name: "external Android asset", releaseJSON: strings.Replace(androidRelease, androidURL, "https://example.test/asset", 1), imageJSON: imageJSON, commit: revision, wantImage: true},
		{name: "unpublished Android asset", releaseJSON: strings.Replace(androidRelease, androidAsset, strings.Replace(androidAsset, "uploaded", "open", 1), 1), imageJSON: imageJSON, commit: revision, wantImage: true},
		{name: "older release without metadata", releaseJSON: strings.Replace(releaseJSON, asset, "", 1)},
		{name: "prerelease", releaseJSON: strings.Replace(releaseJSON, `{"tag_name"`, `{"prerelease":true,"tag_name"`, 1), wantErr: "not a published stable"},
		{name: "draft", releaseJSON: strings.Replace(releaseJSON, `{"tag_name"`, `{"draft":true,"tag_name"`, 1), wantErr: "not a published stable"},
		{name: "unpublished", releaseJSON: strings.Replace(releaseJSON, `"2026-12-01T10:00:00Z"`, "null", 1), wantErr: "not a published stable"},
		{name: "invalid stable version", releaseJSON: strings.Replace(releaseJSON, tag, "v0.01.10", 1), wantErr: "not a published stable"},
		{name: "foreign asset", releaseJSON: strings.Replace(releaseJSON, assetURL, "https://example.test/server-image.json", 1), wantErr: "invalid server image metadata asset"},
		{name: "duplicate asset", releaseJSON: strings.Replace(releaseJSON, asset, asset+","+asset, 1), wantErr: "invalid server image metadata asset"},
		{name: "wrong checksum", releaseJSON: releaseJSON, imageJSON: imageJSON + " ", wantErr: "checksum mismatch"},
		{name: "invalid image digest", releaseJSON: withoutChecksum, imageJSON: strings.Replace(imageJSON, digest, "sha256:invalid", 1), wantErr: "invalid server image metadata"},
		{name: "invalid revision", releaseJSON: withoutChecksum, imageJSON: strings.Replace(imageJSON, revision, "abcdef", 1), wantErr: "invalid server image metadata"},
		{name: "wrong version", releaseJSON: withoutChecksum, imageJSON: strings.Replace(imageJSON, "0.1.10", "0.1.11", 1), wantErr: "invalid server image metadata"},
		{name: "wrong commit", releaseJSON: releaseJSON, imageJSON: imageJSON, commit: strings.Repeat("c", 40), wantErr: "revision does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: releaseRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.Header.Get("Authorization") != "" {
					t.Errorf("unexpected GitHub request method or authorization")
				}
				switch req.URL.String() {
				case releaseAPI + "/releases/latest":
					return releaseTestResponse(http.StatusOK, tt.releaseJSON), nil
				case assetURL:
					if tt.imageJSON == "" {
						t.Error("unexpected asset download")
					}
					return releaseTestResponse(http.StatusOK, tt.imageJSON), nil
				case releaseAPI + "/commits/tags/" + tag:
					if tt.commit == "" || req.Header.Get("Accept") != "application/vnd.github.sha" {
						t.Error("unexpected commit lookup")
					}
					return releaseTestResponse(http.StatusOK, tt.commit), nil
				default:
					t.Errorf("unexpected GitHub URL: %s", req.URL)
					return releaseTestResponse(http.StatusNotFound, ""), nil
				}
			})}
			got, err := latestReleaseImage(t.Context(), client)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantImage {
				want := releaseImage{Version: "0.1.10", Revision: revision, Digest: digest, androidPublished: tt.wantAndroid}
				if got == nil || *got != want {
					t.Fatalf("image = %+v, want %+v", got, want)
				}
			} else if got != nil {
				t.Fatalf("image = %+v, want nil", got)
			}
		})
	}
}

func TestReleaseDownloadRedirect(t *testing.T) {
	github := &http.Request{URL: &url.URL{Scheme: "https", Host: "github.com"}}
	api := &http.Request{URL: &url.URL{Scheme: "https", Host: "api.github.com"}}
	allowed := &http.Request{URL: &url.URL{Scheme: "https", Host: "release-assets.githubusercontent.com"}}
	if err := releaseDownloadRedirect(allowed, []*http.Request{github}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"github.com", "release-assets.githubusercontent.com.example.test", "release-assets.githubusercontent.com:443"} {
		redirect := &http.Request{URL: &url.URL{Scheme: "https", Host: host}}
		if !errors.Is(releaseDownloadRedirect(redirect, []*http.Request{github}), http.ErrUseLastResponse) {
			t.Errorf("allowed redirect to %s", host)
		}
	}
	if !errors.Is(releaseDownloadRedirect(allowed, []*http.Request{api}), http.ErrUseLastResponse) {
		t.Error("allowed redirect from GitHub API")
	}
}

func TestReconcileRelease(t *testing.T) {
	desired := releaseImage{Version: "0.1.10", Revision: strings.Repeat("a", 40), Digest: "sha256:" + strings.Repeat("b", 64)}
	image := releaseImageRepo + ":" + desired.Version + "@" + desired.Digest
	old := releaseImageRepo + ":0.1.9"
	newer := releaseImageRepo + ":0.1.11"
	differentDigest := releaseImageRepo + ":0.1.10@sha256:" + strings.Repeat("c", 64)
	const deploymentURL = "https://kubernetes.default.svc/apis/apps/v1/namespaces/oxwaldpass/deployments/oxwaldpass"

	deployment := func(image, resourceVersion string, generation, observed, replicas, updated int) string {
		return fmt.Sprintf(`{
			"metadata":{"generation":%d,"resourceVersion":%q},
			"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"sidecar","image":"sidecar:1"},{"name":"oxwaldpass","image":%q}]}}},
			"status":{"observedGeneration":%d,"replicas":%d,"updatedReplicas":%d,"readyReplicas":%d,"availableReplicas":%d}
		}`, generation, resourceVersion, image, observed, replicas, updated, replicas, replicas)
	}
	type step struct {
		method          string
		status          int
		body            string
		resourceVersion string
	}
	get := func(body string) step { return step{method: http.MethodGet, status: http.StatusOK, body: body} }
	patch := func(status int, body, resourceVersion string) step {
		return step{method: http.MethodPatch, status: status, body: body, resourceVersion: resourceVersion}
	}
	tests := []struct {
		name    string
		steps   []step
		ready   bool
		wantErr string
	}{
		{name: "same pinned image ready", ready: true, steps: []step{get(deployment(image, "5", 2, 2, 1, 1))}},
		{name: "same pinned image awaits ongoing rollout", ready: true, steps: []step{
			get(deployment(image, "5", 2, 1, 1, 1)),
			get(deployment(image, "6", 2, 2, 1, 1)),
		}},
		{name: "same unpinned tag", steps: []step{get(deployment(releaseImageRepo+":0.1.10", "5", 2, 2, 1, 1))}},
		{name: "different digest for the same tag", steps: []step{get(deployment(differentDigest, "5", 2, 2, 1, 1))}, wantErr: "refusing to change the digest"},
		{name: "downgrade skipped", steps: []step{get(deployment(newer, "5", 2, 2, 1, 1))}},
		{name: "foreign image", steps: []step{get(deployment("example.test/oxwaldpass:0.1.9", "2", 1, 1, 1, 1))}, wantErr: "not a stable OxwaldPass release"},
		{name: "upgrade waits for controller and replacement replicas", ready: true, steps: []step{
			get(deployment(old, "5", 1, 1, 1, 1)),
			patch(http.StatusOK, deployment(image, "6", 2, 1, 1, 1), "5"),
			get(deployment(image, "7", 2, 2, 2, 1)),
			get(deployment(image, "8", 2, 2, 1, 1)),
		}},
		{name: "resourceVersion race rereads and honors a newer deployment", steps: []step{
			get(deployment(old, "5", 1, 1, 1, 1)),
			patch(http.StatusUnprocessableEntity, "", "5"),
			get(deployment(newer, "6", 2, 2, 1, 1)),
		}},
		{name: "concurrent image change during rollout", steps: []step{
			get(deployment(old, "5", 1, 1, 1, 1)),
			patch(http.StatusOK, deployment(image, "6", 2, 1, 1, 1), "5"),
			get(deployment(newer, "7", 3, 3, 1, 1)),
		}, wantErr: "image changed during rollout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			client := &http.Client{Transport: releaseRoundTripper(func(req *http.Request) (*http.Response, error) {
				if calls >= len(tt.steps) {
					t.Errorf("unexpected request %s", req.Method)
					return releaseTestResponse(http.StatusInternalServerError, ""), nil
				}
				step := tt.steps[calls]
				calls++
				if req.Method != step.method || req.URL.String() != deploymentURL || req.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("unexpected Kubernetes request method, URL, or credentials")
				}
				if step.method == http.MethodPatch {
					if req.Header.Get("Content-Type") != "application/json-patch+json" {
						t.Error("wrong Kubernetes PATCH content type")
					}
					var operations []map[string]string
					if err := json.NewDecoder(req.Body).Decode(&operations); err != nil {
						t.Fatal(err)
					}
					expected := []map[string]string{
						{"op": "test", "path": "/metadata/resourceVersion", "value": step.resourceVersion},
						{"op": "replace", "path": "/spec/template/spec/containers/1/image", "value": image},
					}
					if !reflect.DeepEqual(operations, expected) {
						t.Fatalf("unexpected image-only patch: %+v", operations)
					}
				}
				return releaseTestResponse(step.status, step.body), nil
			})}
			kube := releaseCluster{client: client, deploymentURL: deploymentURL, token: "test-token"}
			ready, err := kube.reconcile(t.Context(), desired, time.Millisecond)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("reconcile error = %v, want %q", err, tt.wantErr)
			}
			if calls != len(tt.steps) {
				t.Fatalf("requests = %d, want %d", calls, len(tt.steps))
			}
			if ready != tt.ready {
				t.Fatalf("ready = %v, want %v", ready, tt.ready)
			}
		})
	}
}

func TestVerifyReleaseDiscovery(t *testing.T) {
	revision := strings.Repeat("a", 40)
	tests := []struct {
		name    string
		status  int
		body    string
		header  string
		wantErr bool
	}{
		{name: "verified", status: http.StatusOK, body: `{"issuer":"https://oxwald.ru/pass"}`, header: revision},
		{name: "wrong issuer", status: http.StatusOK, body: `{"issuer":"https://example.test/pass"}`, header: revision, wantErr: true},
		{name: "old revision", status: http.StatusOK, body: `{"issuer":"https://oxwald.ru/pass"}`, header: strings.Repeat("b", 40), wantErr: true},
		{name: "unavailable", status: http.StatusServiceUnavailable, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: releaseRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.String() != publicIssuer+"/.well-known/openid-configuration" ||
					req.Header.Get("Authorization") != "" {
					t.Error("unexpected public OIDC discovery request")
				}
				resp := releaseTestResponse(tt.status, tt.body)
				resp.Header = make(http.Header)
				resp.Header.Set(oidc.ReleaseRevisionHeader, tt.header)
				return resp, nil
			})}
			if err := verifyReleaseDiscovery(t.Context(), client, revision); (err != nil) != tt.wantErr {
				t.Fatalf("verifyReleaseDiscovery error = %v, expected error = %v", err, tt.wantErr)
			}
		})
	}
}
