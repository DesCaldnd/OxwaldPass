package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestConfiguredGitHubBufferPublisher(t *testing.T) {
	const policyJSON = `{"oxwald.buffer":{
		"repository":"DesCaldnd/OxwaldBuffer","repository_id":"1390430831","owner_id":"77827817",
		"branch":"main","environment":"pass-release","workflow":".github/workflows/release.yml",
		"runner":"github-hosted","assets":{"WINDOWS":"OxwaldBuffer-windows-x64.exe"}
	}}`
	targets, err := parseConfiguredGitHubPublishers(policyJSON, "https://oxwald.ru/pass")
	if err != nil || len(targets) != 1 {
		t.Fatalf("parse publisher policy: %+v: %v", targets, err)
	}
	target := targets[0]
	const sourceSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const url = "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v1.2.3/OxwaldBuffer-windows-x64.exe"
	release := configuredGitHubRelease{
		ibookGitHubRelease: ibookGitHubRelease{
			SourceSHA: sourceSHA, Version: "1.2.3", BuildNumber: 23, SHA256: strings.Repeat("b", 64),
			DownloadURL: url,
		},
		Platform: "WINDOWS", SignatureEd25519: make([]byte, 64),
	}
	body, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	var decoded configuredGitHubRelease
	if !decodeReleaseRequest(json.NewDecoder(bytes.NewReader(body)), &decoded) || !target.validRelease(decoded, sourceSHA) {
		t.Fatalf("configured Buffer release JSON rejected: %s", body)
	}
	release.Platform = "ANDROID"
	if target.validRelease(release, sourceSHA) {
		t.Fatal("unconfigured platform allowed")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	keys := &githubActionsKeys{keys: map[string]*rsa.PublicKey{"test": &key.PublicKey}, validUntil: now.Add(time.Hour), now: func() time.Time { return now }}
	policy := target.policy
	claims := githubReleaseClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: githubActionsIssuer, Subject: policy.subject, Audience: jwt.ClaimStrings{policy.audience},
			ID: "buffer-assertion-1", IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
		Repository: policy.repository, RepositoryID: policy.repositoryID, Owner: policy.owner, OwnerID: policy.ownerID,
		Actor: policy.owner, ActorID: policy.ownerID, Event: "push",
		Ref: policy.ref, RefType: "branch", SHA: sourceSHA, Environment: policy.environment,
		Runner: policy.runner, Workflow: policy.workflow, WorkflowSHA: sourceSHA,
	}
	verify := func(claims githubReleaseClaims) error {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "test"
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifyGitHubPublisher(t.Context(), keys, signed, policy)
		return err
	}
	if err := verify(claims); err != nil {
		t.Fatal(err)
	}
	claims.Subject = policy.alternateSubject
	if err := verify(claims); err != nil {
		t.Fatal(err)
	}
	claims.RepositoryID = ibookPublisherRepoID
	if err := verify(claims); err != errGitHubReleaseScope {
		t.Fatalf("unrelated immutable GitHub repository ID was accepted: %v", err)
	}
}

func TestConfiguredGitHubPublisherRejectsUnsafeTargets(t *testing.T) {
	for _, raw := range []string{
		`{"oxwald.ibook":{}}`,
		`{"oxwald.buffer":{"unknown":"config"}}`,
		`{"oxwald.buffer":{},"oxwald.foreign":{}}`,
		"null",
		"{} {}",
	} {
		if _, err := parseConfiguredGitHubPublishers(raw, "https://oxwald.ru/pass"); err == nil {
			t.Fatalf("accepted unsafe publisher config %s", raw)
		}
	}
}
