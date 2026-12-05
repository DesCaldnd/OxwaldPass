# OxwaldPass on k3s

The base deploys PostgreSQL 17 and the ntfy cache on `local-path`, and the
OxwaldPass blob store on `hdd`. The latter class must provision volumes on
the RAID1 mount with reclaim policy `Retain`. The provisioned blob and cache
directories must be writable by UID/GID 65532. PostgreSQL uses a single
replica and a headless Service. Keep database backups independently of the
`local-path` PVC, whose default reclaim policy is `Delete`.

The Traefik Kubernetes Ingress and CRD providers must both be active. Traefik
uses the `oxwald.ru` certificate already loaded in its default TLS store.
The Web UI, REST API and OIDC retain `/pass` on the upstream request.
`/pulse` stays on the upstream request as well. Native gRPC clients connect to
`oxwald.ru:443` using TLS and standard service/method paths. Traefik connects
to the pod using h2c.

For Android passkeys, create the optional `oxwaldpass-webauthn` ConfigMap in
`oxwaldpass` with `WEBAUTHN_ANDROID_SHA256` set to the SHA-256 certificate
fingerprint reported by `apksigner verify --print-certs` on the signed release
APK. The exact `/.well-known/assetlinks.json` route serves the Digital Asset
Links statement. Restart the OxwaldPass Deployment if that ConfigMap is
created or changed after initial deployment.

## Initial rollout

1. Make the release image `ghcr.io/descaldnd/oxwaldpass:0.1.0` readable by the
   cluster. Create the namespace with `kubectl apply -f deploy/k3s/namespace.yaml`.
2. Create the Secrets below in the `oxwaldpass` namespace from your secret
   manager. Keep the signing seed backed up with PostgreSQL so restores can
   decrypt the stored signing keys.

   | Secret | Keys |
   | --- | --- |
   | `oxwaldpass-database` | `POSTGRES_PASSWORD` and `DATABASE_URL`. Construct the URL with user/database `oxwaldpass`, host `postgres:5432`, the URL-encoded password and `sslmode=disable` for the in-cluster connection. |
   | `oxwaldpass-runtime` | `SIGNING_KEY_SEED` from at least 32 cryptographically random bytes encoded as text, and `NTFY_URL` using the `publisher` user, its URL-encoded password and host `ntfy:80`. |
   | `oxwaldpass-ntfy` | `NTFY_AUTH_USERS` in the form `publisher:<bcrypt-hash>:user`. Generate the hash from the same publisher password with `ntfy user hash`. |
   | `oxwaldpass-bootstrap-owner` | `OWNER_USERNAME`, `OWNER_EMAIL`, `OWNER_DISPLAY_NAME` and `OWNER_PASSWORD`. Create this Secret just before bootstrapping. |

3. Check and apply the manifests. For later releases, use a Kustomize image
   override or enable automatic server updates.

   ```sh
   kubectl kustomize deploy/k3s
   kubectl apply --dry-run=server -k deploy/k3s
   kubectl apply -k deploy/k3s
   kubectl -n oxwaldpass rollout status statefulset/postgres --timeout=180s
   kubectl -n oxwaldpass rollout status deployment/ntfy --timeout=180s
   kubectl -n oxwaldpass rollout status deployment/oxwaldpass --timeout=180s
   ```

4. Bootstrap the owner once, then remove its temporary Secret after the job
   succeeds.

   ```sh
   kubectl apply -f deploy/k3s/bootstrap-owner.yaml
   kubectl -n oxwaldpass wait --for=condition=complete job/oxwaldpass-bootstrap-owner --timeout=300s
   kubectl -n oxwaldpass delete secret oxwaldpass-bootstrap-owner
   ```

5. Check the public HTTP routes from outside of the cluster. When signed out,
   the Pulse dashboard redirects to the sign-in page. Confirm the pod's idle
   usage with the metrics API. Exercise the eight acceptance flows described
   in [the specification](../../docs/TZ-OXWALD-ID.md).

   ```sh
   curl --fail https://oxwald.ru/pass/.well-known/openid-configuration
   curl --fail --location https://oxwald.ru/pulse
   curl --fail https://oxwald.ru/ntfy
   kubectl -n oxwaldpass top pod -l app.kubernetes.io/component=server
   ```

## Automatic server updates

The Release workflow publishes `server-image.json` with the stable release
version, Git revision, and GHCR manifest digest. The opt-in CronJob checks the
latest published stable release every five minutes. It updates the
`oxwaldpass` Deployment to the published digest and checks rollout readiness
and public OIDC discovery. The server applies database migrations during
startup. The Release workflow remains in progress for up to 15 minutes after
publishing while its **Verify production deployment** job waits for public
OIDC discovery to report the released commit in `X-OxwaldPass-Revision`.

The CronJob uses a projected service account token whose Role grants only
`get` and `patch` on the named Deployment in the `oxwaldpass` namespace.
It needs network access to the Kubernetes API and public GitHub and OxwaldPass
endpoints. Runner pods and GitHub Actions need no cluster credentials.

For the first setup, start the installation as soon as the GitHub release
containing `reconcile-release` and `server-image.json` is public and the
deployment verification job is waiting. Set `release_tag` to that release.
The CronJob starts suspended. Pin its controller image and run one
reconciliation before enabling the schedule.

```bash
(
  set -euo pipefail
  release_tag=v0.1.4
  controller_digest=$(
    gh release download "$release_tag" --repo DesCaldnd/OxwaldPass \
      --pattern server-image.json --output - |
      jq -er --arg version "${release_tag#v}" '
        select(.version == $version)
        | .digest | strings | select(test("^sha256:[0-9a-f]{64}$"))'
  )

  kubectl apply -f deploy/k3s/release-autodeploy.yaml
  kubectl -n oxwaldpass set image cronjob/oxwaldpass-release-deployer \
    "reconcile-release=ghcr.io/descaldnd/oxwaldpass@$controller_digest"

  check_job="oxwaldpass-release-test-$(date +%s)"
  kubectl -n oxwaldpass create job --from=cronjob/oxwaldpass-release-deployer "$check_job"
  kubectl -n oxwaldpass wait --for=condition=complete "job/$check_job" --timeout=360s
  kubectl -n oxwaldpass logs "job/$check_job"

  kubectl -n oxwaldpass patch cronjob oxwaldpass-release-deployer \
    --type=merge -p '{"spec":{"suspend":false}}'
)
```

The controller image remains pinned as the application image advances. To
update the controller, set the CronJob image to a newer controller digest.
When applying the base manifests again, use an image override with the current
application digest to preserve the deployed version. If verification times
out during first setup, finish enabling the CronJob and rerun only **Verify
production deployment** in the original Release run.

To pause updates before a manual rollback, suspend the CronJob and wait for any
running reconciliation to finish.

```sh
kubectl -n oxwaldpass patch cronjob oxwaldpass-release-deployer \
  --type=merge -p '{"spec":{"suspend":true}}'
```

## OxwaldIBook release trust

Use the base64 DER SubjectPublicKeyInfo of OxwaldIBook's existing RSA-4096
Android signing certificate. The anchor in the OxwaldIBook repository is
`ecosystem/oxwaldibook-android-release-spki.b64`. The Android clients pin this
public key in their source. Configure the same value in the
`APP_RELEASE_TRUST_JSON` entry of the `oxwaldpass-app-releases` ConfigMap in the
`oxwaldpass` namespace.

```json
{
  "oxwald.ibook": {
    "ANDROID": {
      "rsa_public_key_der": "<base64 DER SPKI RSA-4096>",
      "download_url": "https://github.com/DesCaldnd/OxwaldIBook/releases/download/v{version}/OxwaldIBook-android.apk"
    }
  }
}
```

The Deployment references that ConfigMap as an optional input. On an existing
installation, add the ConfigMap reference to the running Deployment during the
rollout while preserving the deployed image. Automatic reconciliation changes
the container image and keeps the configured environment. A new Pod reads the
current ConfigMap value. Without the release key configuration, the server
keeps OxwaldPass self-updates available and companion releases are disabled.
The protected OxwaldIBook Android release workflow uses its existing Android
signing keystore to sign the raw APK SHA-256 digest and publishes the 512-byte
signature beside the APK.

The public OxwaldPass issuer accepts GitHub Actions OIDC assertions for
`POST https://oxwald.ru/pass/releases/oxwald.ibook`. Use the same URL as the
OIDC audience. The assertion must come from the owner-triggered, self-hosted
`.github/workflows/release.yml@refs/heads/main` job in the protected
`android-release` GitHub Environment. The server verifies GitHub's
immutable repository and owner IDs, subject, workflow, branch, environment,
and source commit. A GitHub App access token or an OxwaldPass user token cannot
authenticate to this endpoint.

Send JSON containing `sourceSha`, `version`, `buildNumber`, `sha256`,
`downloadUrl`, and `changelog`. The app and platform are fixed to
OxwaldIBook Android. Publish the exact GitHub APK and detached signature
before the request. OxwaldPass checks the published GitHub asset digest,
tag commit, and detached signature before recording the release.
Retry temporary HTTP failures with a fresh assertion and the same release
metadata. A retry of an identical release uses the stored record.

For approval-gated verification without writing a release, send
`POST /pass/releases/oxwald.ibook/verify` with the same assertion audience
and JSON containing only `sourceSha`. A successful proof returns HTTP 204.

To repair a missing Feed notice for the first published Android release,
an operator can run this exact version in the deployed OxwaldPass container:

```sh
kubectl -n oxwaldpass exec deployment/oxwaldpass -- /oxwaldpass reconcile-ibook-release-notices 1.2.1
```

The command verifies the stored release against the configured RSA trust,
finds eligible active accounts, inserts only missing notices, and uses the
normal notification delivery path. It does not publish an APK or require an
OxwaldPass user token.

## ntfy topics

Use `https://oxwald.ru/ntfy` as the subscriber endpoint. Traefik strips that
prefix for topic APIs and uses the health endpoint at the bare URL. The
backend URL uses the in-cluster Service and the publisher credentials. The
publisher can write only. Anonymous users cannot publish or subscribe.

For Android release push, install the ntfy Android app and enable its
UnifiedPush distributor. Set its default server to `https://oxwald.ru/ntfy`
and add a dedicated ntfy subscriber account for this server. In OxwaldPass,
sign in, open **Я → Приложения**, turn on **Push об обновлениях**, and
allow Android notifications. The distributor creates a private `up` topic. Grant the subscriber access to that specific
topic using the subscriber and topic assigned to the device:

```sh
kubectl -n oxwaldpass exec -it deployment/ntfy -- ntfy user add device-account
kubectl -n oxwaldpass exec deployment/ntfy -- ntfy access device-account up-example ro
```

Enter the subscriber credentials in ntfy. If the distributor creates a new
topic, grant read access to that topic and revoke the obsolete grant. Keep
the publisher credentials on the server. Tap a release notification or its
update action to open the OxwaldPass Update Center. The release must belong
to an app registered with OxwaldPass and match an eligible device and account.

ntfy rejects a `base-url` with a path, so this deployment
offers the topic APIs under the proxy prefix. The embedded ntfy browser
interface and its root-scoped assets are outside this setup.

## Actions Runner Controller

Register a separate runner scale set for `DesCaldnd/OxwaldPass` in an
isolated runner namespace. Use a GitHub App installed on OxwaldPass with
repository Administration read/write for registration. Create an ARC
credential Secret in that runner namespace with the keys `github_app_id`,
`github_app_installation_id` and `github_app_private_key`.

Install the `gha-runner-scale-set` chart at the version compatible with the
cluster's controller. Use `githubConfigUrl` set to
`https://github.com/DesCaldnd/OxwaldPass`, `githubConfigSecret` set to the
new Secret's name and `runnerScaleSetName` set to `oxwald-k3s`. The OCI
build uses Docker Buildx with the scale set's Docker-in-Docker mode
(`containerMode.type=dind`). If the
controller uses namespace allowlists or requires an explicit
`controllerServiceAccount` reference, include this new runner namespace
in its scope and use the existing controller's service account reference.
The runner count in OxwaldPass should increase without changing the existing
OxwaldDesign scale set.

For this public repository, require approval of workflows from all outside
contributors and review changes to `.github/` before approval. The workflows
assign trusted owner PRs and releases to the ARC runner and route other PR
checks to GitHub-hosted runners.

The Android release job reads the GitHub Actions Secrets
`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`
and `ANDROID_KEY_PASSWORD`. Each stable release publishes the Android APK,
Windows installer, macOS DMG, and `server-image.json` with a `SHA256SUMS`
file covering all four assets. The server image is pushed to GHCR before the
GitHub release goes live. Configure the GHCR package as public so k3s can pull
it without credentials.

[GitHub ARC deployment instructions](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets)

[GitHub ARC authentication and permissions](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/authenticate-to-the-api)
