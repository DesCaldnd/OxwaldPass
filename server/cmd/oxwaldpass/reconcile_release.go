package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
)

const (
	releaseAPI       = "https://api.github.com/repos/DesCaldnd/OxwaldPass"
	releaseDownloads = "https://github.com/DesCaldnd/OxwaldPass/releases/download"
	releaseImageRepo = "ghcr.io/descaldnd/oxwaldpass"
	releaseAssetName = "server-image.json"
	publicIssuer     = "https://oxwald.ru/pass"
	serviceAccount   = "/var/run/secrets/kubernetes.io/serviceaccount"
	deploymentName   = "oxwaldpass"
)

var (
	stableVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	revisionPattern      = regexp.MustCompile(`^[a-f0-9]{40}$`)
	digestPattern        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	namespacePattern     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

type releaseImage struct {
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Digest   string `json:"digest"`

	androidPublished bool
}

func runReconcileRelease(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("reconcile-release does not take arguments")
	}

	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	github := &http.Client{Timeout: 15 * time.Second, CheckRedirect: releaseDownloadRedirect}
	release, err := latestReleaseImage(ctx, github)
	if err != nil {
		return err
	}
	if release == nil {
		slog.Info("latest release has no server image metadata")
		return nil
	}

	namespace, err := os.ReadFile(filepath.Join(serviceAccount, "namespace"))
	if err != nil {
		return fmt.Errorf("read pod namespace: %w", err)
	}
	ns := strings.TrimSpace(string(namespace))
	if !namespacePattern.MatchString(ns) {
		return errors.New("invalid pod namespace")
	}
	ca, err := os.ReadFile(filepath.Join(serviceAccount, "ca.crt"))
	if err != nil {
		return fmt.Errorf("read Kubernetes CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid Kubernetes CA")
	}
	token, err := os.ReadFile(filepath.Join(serviceAccount, "token"))
	if err != nil {
		return fmt.Errorf("read Kubernetes service account token: %w", err)
	}
	bearer := strings.TrimSpace(string(token))
	if bearer == "" || strings.ContainsAny(bearer, " \t\r\n") {
		return errors.New("invalid Kubernetes service account token")
	}
	cluster := releaseCluster{
		client: &http.Client{
			Timeout:       15 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		deploymentURL: "https://kubernetes.default.svc/apis/apps/v1/namespaces/" + ns + "/deployments/" + deploymentName,
		token:         bearer,
	}
	ready, err := cluster.reconcile(ctx, *release, 3*time.Second)
	if err != nil || !ready {
		return err
	}
	return verifyReleaseDiscovery(ctx, github, release.Revision)
}

func releaseDownloadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 1 && via[0].URL.Host == "github.com" &&
		req.URL.Scheme == "https" && req.URL.User == nil &&
		(req.URL.Host == "release-assets.githubusercontent.com" || req.URL.Host == "objects.githubusercontent.com") {
		return nil
	}
	return http.ErrUseLastResponse
}

func latestReleaseImage(ctx context.Context, client *http.Client) (*releaseImage, error) {
	get := func(address, accept string, maxBytes int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		resp, err := client.Do(req)
		if err != nil {
			// Asset CDN URLs use query credentials. Do not log request errors or redirects.
			return nil, errors.New("GitHub request failed")
		}
		return readReleaseResponse(resp, maxBytes)
	}

	data, err := get(releaseAPI+"/releases/latest", "application/vnd.github+json", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("load latest release: %w", err)
	}
	var release struct {
		Tag         string    `json:"tag_name"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return nil, errors.New("invalid GitHub release response")
	}
	version, tagged := strings.CutPrefix(release.Tag, "v")
	if _, valid := stableVersion(version); !tagged || !valid || release.Draft || release.Prerelease || release.PublishedAt.IsZero() {
		return nil, errors.New("GitHub latest release is not a published stable version")
	}
	assetURL := releaseDownloads + "/" + release.Tag + "/" + releaseAssetName
	var found, androidPublished bool
	var assetDigest string
	for _, asset := range release.Assets {
		if asset.Name == "OxwaldPass-android.apk" {
			androidPublished = asset.State == "uploaded" && asset.Size > 0 &&
				asset.URL == releaseDownloads+"/"+release.Tag+"/"+asset.Name
		}
		if asset.Name != releaseAssetName {
			continue
		}
		if found || asset.State != "uploaded" || asset.URL != assetURL {
			return nil, errors.New("invalid server image metadata asset")
		}
		found, assetDigest = true, asset.Digest
	}
	if !found {
		return nil, nil
	}
	data, err = get(assetURL, "application/octet-stream", 4096)
	if err != nil {
		return nil, fmt.Errorf("load server image metadata: %w", err)
	}
	if assetDigest != "" && assetDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(data)) {
		return nil, errors.New("server image metadata asset checksum mismatch")
	}
	var image releaseImage
	if err := json.Unmarshal(data, &image); err != nil || image.Version != version ||
		!revisionPattern.MatchString(image.Revision) || !digestPattern.MatchString(image.Digest) {
		return nil, errors.New("invalid server image metadata")
	}
	data, err = get(releaseAPI+"/commits/tags/"+release.Tag, "application/vnd.github.sha", 128)
	if err != nil {
		return nil, fmt.Errorf("verify release tag revision: %w", err)
	}
	if strings.TrimSpace(string(data)) != image.Revision {
		return nil, errors.New("server image metadata revision does not match the release tag")
	}
	image.androidPublished = androidPublished
	return &image, nil
}

func stableVersion(version string) ([3]uint64, bool) {
	var parts [3]uint64
	match := stableVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return parts, false
	}
	for i, value := range match[1:] {
		number, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return parts, false
		}
		parts[i] = number
	}
	return parts, true
}

func readReleaseResponse(resp *http.Response, maxBytes int64) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("could not read response within size limit")
	}
	return data, nil
}

func verifyReleaseDiscovery(ctx context.Context, client *http.Client, revision string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicIssuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("public OIDC discovery: %w", err)
	}
	data, err := readReleaseResponse(resp, 32<<10)
	if err != nil {
		return fmt.Errorf("public OIDC discovery: %w", err)
	}
	var discovery struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(data, &discovery); err != nil || discovery.Issuer != publicIssuer {
		return errors.New("public OIDC discovery returned an unexpected issuer")
	}
	if resp.Header.Get(oidc.ReleaseRevisionHeader) != revision {
		return errors.New("public OIDC discovery is not serving the release revision")
	}
	slog.Info("public OIDC discovery verified", "issuer", publicIssuer, "revision", revision)
	return nil
}

type releaseCluster struct {
	client        *http.Client
	deploymentURL string
	token         string
}

type releaseDeployment struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
		Generation      int64  `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas int `json:"replicas"`
		Template struct {
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		Replicas           int   `json:"replicas"`
		UpdatedReplicas    int   `json:"updatedReplicas"`
		ReadyReplicas      int   `json:"readyReplicas"`
		AvailableReplicas  int   `json:"availableReplicas"`
	} `json:"status"`
}

func (c releaseCluster) request(ctx context.Context, method string, body []byte) (*releaseDeployment, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.deploymentURL, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/json-patch+json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("Kubernetes %s Deployment: %w", method, err)
	}
	data, err := readReleaseResponse(resp, 1<<20)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("Kubernetes %s Deployment: %w", method, err)
	}
	var deployment releaseDeployment
	if err := json.Unmarshal(data, &deployment); err != nil {
		return nil, resp.StatusCode, errors.New("invalid Kubernetes Deployment response")
	}
	return &deployment, resp.StatusCode, nil
}

func (d *releaseDeployment) container() (index int, image string, err error) {
	for i, container := range d.Spec.Template.Spec.Containers {
		if container.Name == deploymentName {
			return i, container.Image, nil
		}
	}
	return 0, "", errors.New("OxwaldPass container is missing from Deployment")
}

// reconcile reports whether the desired pinned image is fully available.
func (c releaseCluster) reconcile(ctx context.Context, release releaseImage, pollInterval time.Duration) (bool, error) {
	candidate, valid := stableVersion(release.Version)
	if !valid || !digestPattern.MatchString(release.Digest) {
		return false, errors.New("invalid desired release image")
	}
	desired := releaseImageRepo + ":" + release.Version + "@" + release.Digest
	for attempt := 0; attempt < 3; attempt++ {
		deployment, _, err := c.request(ctx, http.MethodGet, nil)
		if err != nil {
			return false, err
		}
		index, current, err := deployment.container()
		if err != nil {
			return false, err
		}
		ref, trustedRepo := strings.CutPrefix(current, releaseImageRepo+":")
		tag, digest, pinned := strings.Cut(ref, "@")
		installed, valid := stableVersion(tag)
		if !trustedRepo || !valid || (pinned && !digestPattern.MatchString(digest)) {
			return false, errors.New("current Deployment image is not a stable OxwaldPass release")
		}

		switch slices.Compare(installed[:], candidate[:]) {
		case 1:
			slog.Info("skipping older release", "release", release.Version, "deployed", tag)
			return false, nil
		case 0:
			if !pinned {
				slog.Info("release already deployed by tag", "release", tag)
				return false, nil
			}
			if current != desired {
				return false, errors.New("refusing to change the digest of an already pinned release")
			}
			err := c.waitReady(ctx, deployment, desired, pollInterval)
			return err == nil, err
		}

		if deployment.Metadata.ResourceVersion == "" {
			return false, errors.New("Deployment is missing resourceVersion")
		}
		type patchOperation struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value string `json:"value"`
		}
		patch, err := json.Marshal([]patchOperation{
			{Op: "test", Path: "/metadata/resourceVersion", Value: deployment.Metadata.ResourceVersion},
			{Op: "replace", Path: fmt.Sprintf("/spec/template/spec/containers/%d/image", index), Value: desired},
		})
		if err != nil {
			return false, err
		}
		updated, status, err := c.request(ctx, http.MethodPatch, patch)
		if status == http.StatusConflict || status == http.StatusUnprocessableEntity {
			continue
		}
		if err != nil {
			return false, err
		}
		slog.Info("updated OxwaldPass Deployment", "release", release.Version, "revision", release.Revision, "digest", release.Digest)
		err = c.waitReady(ctx, updated, desired, pollInterval)
		return err == nil, err
	}
	return false, errors.New("could not update Deployment after concurrent changes")
}

func (c releaseCluster) waitReady(ctx context.Context, deployment *releaseDeployment, image string, pollInterval time.Duration) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		_, current, err := deployment.container()
		if err != nil {
			return err
		}
		if current != image {
			return errors.New("Deployment image changed during rollout")
		}
		replicas := deployment.Spec.Replicas
		status := deployment.Status
		if replicas > 0 && deployment.Metadata.Generation > 0 &&
			status.ObservedGeneration >= deployment.Metadata.Generation &&
			status.Replicas == replicas && status.UpdatedReplicas == replicas &&
			status.ReadyReplicas == replicas && status.AvailableReplicas == replicas {
			slog.Info("OxwaldPass release is ready", "image", image)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for OxwaldPass rollout: %w", ctx.Err())
		case <-ticker.C:
			deployment, _, err = c.request(ctx, http.MethodGet, nil)
			if err != nil {
				return err
			}
		}
	}
}
