package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	githubActionsIssuer     = "https://token.actions.githubusercontent.com"
	githubActionsKeysURL    = githubActionsIssuer + "/.well-known/jwks"
	ibookPublisherPath      = "/pass/releases/oxwald.ibook"
	ibookPublisherAudience  = "https://oxwald.ru" + ibookPublisherPath
	ibookPublisherRepo      = "DesCaldnd/OxwaldIBook"
	ibookPublisherRepoID    = "1482495283"
	ibookPublisherOwner     = "DesCaldnd"
	ibookPublisherOwnerID   = "77827817"
	ibookPublisherRef       = "refs/heads/main"
	ibookPublisherEnv       = "android-release"
	ibookPublisherWorkflow  = ibookPublisherRepo + "/.github/workflows/release.yml@" + ibookPublisherRef
	ibookPublisherSubject   = "repo:" + ibookPublisherOwner + "@" + ibookPublisherOwnerID + "/OxwaldIBook@" + ibookPublisherRepoID + ":environment:" + ibookPublisherEnv
	githubJWKSRefreshPeriod = 5 * time.Minute
	githubJWKSRefreshFloor  = 20 * time.Second
	githubAssertionMaxAge   = 6 * time.Minute
	githubClockSkew         = 30 * time.Second
)

var (
	errGitHubUnavailable  = errors.New("GitHub release verification is temporarily unavailable")
	errGitHubReleaseAuth  = errors.New("invalid GitHub Actions identity")
	errGitHubReleaseScope = errors.New("GitHub Actions identity is outside the release workflow")
	githubIDPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

type githubReleaseClaims struct {
	jwt.RegisteredClaims
	Repository     string `json:"repository"`
	RepositoryID   string `json:"repository_id"`
	Owner          string `json:"repository_owner"`
	OwnerID        string `json:"repository_owner_id"`
	Actor          string `json:"actor"`
	ActorID        string `json:"actor_id"`
	Event          string `json:"event_name"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type"`
	SHA            string `json:"sha"`
	Environment    string `json:"environment"`
	Runner         string `json:"runner_environment"`
	Workflow       string `json:"workflow_ref"`
	WorkflowSHA    string `json:"workflow_sha"`
	JobWorkflow    string `json:"job_workflow_ref"`
	JobWorkflowSHA string `json:"job_workflow_sha"`
}

type githubPublisherPolicy struct {
	audience, subject, alternateSubject      string
	repository, repositoryID, owner, ownerID string
	ref, environment, runner, workflow       string
}

var legacyIBookPublisherPolicy = githubPublisherPolicy{
	audience: ibookPublisherAudience, subject: ibookPublisherSubject,
	repository: ibookPublisherRepo, repositoryID: ibookPublisherRepoID,
	owner: ibookPublisherOwner, ownerID: ibookPublisherOwnerID,
	ref: ibookPublisherRef, environment: ibookPublisherEnv,
	runner: "self-hosted", workflow: ibookPublisherWorkflow,
}

func verifyGitHubPublisher(ctx context.Context, keys *githubActionsKeys, raw string, policy githubPublisherPolicy) (*githubReleaseClaims, error) {
	now := keys.now()
	claims := new(githubReleaseClaims)
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		id, _ := token.Header["kid"].(string)
		if !githubIDPattern.MatchString(id) {
			return nil, errGitHubReleaseAuth
		}
		for _, header := range []string{"jku", "jwk", "x5u", "crit"} {
			if _, present := token.Header[header]; present {
				return nil, errGitHubReleaseAuth
			}
		}
		return keys.key(ctx, id)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(githubActionsIssuer),
		jwt.WithAudience(policy.audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
		jwt.WithLeeway(githubClockSkew), jwt.WithStrictDecoding(), jwt.WithTimeFunc(func() time.Time { return now }))
	if errors.Is(err, errGitHubUnavailable) {
		return nil, errGitHubUnavailable
	}
	if err != nil || !token.Valid || claims.IssuedAt == nil || claims.NotBefore == nil ||
		!now.Before(claims.ExpiresAt.Time) || !claims.ExpiresAt.After(claims.NotBefore.Time) ||
		!claims.ExpiresAt.After(claims.IssuedAt.Time) ||
		claims.ExpiresAt.Sub(claims.IssuedAt.Time) > githubAssertionMaxAge ||
		!githubIDPattern.MatchString(claims.ID) || len(claims.Audience) != 1 {
		return nil, errGitHubReleaseAuth
	}
	if (claims.Subject != policy.subject && (policy.alternateSubject == "" || claims.Subject != policy.alternateSubject)) ||
		claims.Repository != policy.repository || claims.RepositoryID != policy.repositoryID ||
		claims.Owner != policy.owner || claims.OwnerID != policy.ownerID ||
		claims.Actor != policy.owner || claims.ActorID != policy.ownerID ||
		claims.Ref != policy.ref || claims.RefType != "branch" || claims.Environment != policy.environment ||
		claims.Runner != policy.runner || claims.Workflow != policy.workflow || !revisionPattern.MatchString(claims.SHA) ||
		(claims.WorkflowSHA != "" && claims.WorkflowSHA != claims.SHA) ||
		(claims.JobWorkflow != "" && claims.JobWorkflow != policy.workflow) ||
		(claims.JobWorkflowSHA != "" && claims.JobWorkflowSHA != claims.SHA) ||
		(claims.Event != "push" && claims.Event != "workflow_dispatch") {
		return nil, errGitHubReleaseScope
	}
	return claims, nil
}

type githubActionsKeys struct {
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	validUntil  time.Time
	nextAttempt time.Time
}

func (s *githubActionsKeys) key(ctx context.Context, id string) (*rsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Before(s.validUntil) && s.keys[id] != nil {
		return s.keys[id], nil
	}
	if now.Before(s.nextAttempt) {
		if now.Before(s.validUntil) {
			return nil, errGitHubReleaseAuth
		}
		return nil, errGitHubUnavailable
	}
	s.nextAttempt = now.Add(githubJWKSRefreshFloor)
	keys, err := s.refresh(ctx)
	if err != nil {
		return nil, errGitHubUnavailable
	}
	s.keys = keys
	s.validUntil = s.now().Add(githubJWKSRefreshPeriod)
	if key := keys[id]; key != nil {
		return key, nil
	}
	return nil, errGitHubReleaseAuth
}

func (s *githubActionsKeys) refresh(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubActionsKeysURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	data, err := readReleaseResponse(resp, 128<<10)
	if err != nil {
		return nil, err
	}
	var response struct {
		Keys []struct {
			Type      string `json:"kty"`
			Algorithm string `json:"alg"`
			Use       string `json:"use"`
			ID        string `json:"kid"`
			Modulus   string `json:"n"`
			Exponent  string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &response); err != nil || len(response.Keys) > 32 {
		return nil, errGitHubUnavailable
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, jwk := range response.Keys {
		if jwk.Type != "RSA" || jwk.Algorithm != "RS256" || jwk.Use != "sig" {
			continue
		}
		n, nErr := base64.RawURLEncoding.Strict().DecodeString(jwk.Modulus)
		e, eErr := base64.RawURLEncoding.Strict().DecodeString(jwk.Exponent)
		if nErr != nil || eErr != nil || len(n) < 256 || len(n) > 512 || len(e) < 1 || len(e) > 4 ||
			!githubIDPattern.MatchString(jwk.ID) || keys[jwk.ID] != nil {
			return nil, errGitHubUnavailable
		}
		exponent := new(big.Int).SetBytes(e).Int64()
		modulus := new(big.Int).SetBytes(n)
		if exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 || modulus.BitLen() < 2048 || modulus.Bit(0) == 0 {
			return nil, errGitHubUnavailable
		}
		keys[jwk.ID] = &rsa.PublicKey{N: modulus, E: int(exponent)}
	}
	if len(keys) == 0 {
		return nil, errGitHubUnavailable
	}
	return keys, nil
}
