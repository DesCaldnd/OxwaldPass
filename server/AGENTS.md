# OxwaldPass Go Server (`server/`)

Self-hosted Identity, Ecosystem, Vault, and Telemetry (`OxwaldPulse`) backend for the Oxwald ecosystem.
Compiled into a single static Go binary (`cmd/oxwaldpass`) serving HTTP/1.1, OIDC/OAuth 2.1, embedded Web UI, and gRPC (`h2c`) over a single port (`:8080`).

## Architecture & Packages

| Package | Responsibility |
| --- | --- |
| `cmd/oxwaldpass` | Binary entrypoint (`serve`, `migrate`, `bootstrap-owner`, `healthcheck`), `h2c` single-port HTTP+gRPC mux, gRPC JWT auth interceptors, and `webAdapter` wiring. |
| `internal/config` | Environment variable loading, defaults, and validation. |
| `internal/db` | PostgreSQL 17 `pgxpool` connection, advisory-locked idempotent SQL migrations (`migrations/001_init.sql`), and UUIDv7 generator. |
| `internal/storage` | `BlobStore` interface and `LocalHDDStore` (atomic temp-file + fsync + rename with path-traversal protection) for Vault blobs and app release artifacts. |
| `internal/auth` | Ed25519 `KeyManager` (JWKS + rotation + AES-256-GCM key encryption at rest), `JWTManager`, Argon2id password hashing, TOTP + backup codes, WebAuthn helpers, `PassportManager` (30-day offline passports), `RevocationHub`, `QRManager` (number matching + Ed25519 approval), and `AuthServiceServer`. |
| `internal/oidc` | OAuth 2.1 + OIDC Provider (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/token`, `/device/authorize`, `/revoke`, `/userinfo`) with PKCE S256, refresh token rotation, and tier-enforced scopes. |
| `internal/registration` | Registration modes (`INVITE_ONLY`, `APPROVAL_QUEUE`, `CLOSED`), invite codes/tokens, and owner approval queue. |
| `internal/users` | `UserServiceServer` (`GetMyProfile`, `UpdateMyProfile` with cross-app theme preferences). |
| `internal/groups` | `GroupsServiceServer` (1 Family per user + multi-Team RBAC, invites, revocation hooks). |
| `internal/devices` | `DevicesServiceServer` (device registration, Ed25519/X25519 keys, signed group key bundles, LAN peer discovery `PeerHub`, revocation hooks). |
| `internal/apps` | `AppsServiceServer` (app catalog, manifests, semver release checking, and self-hosted release artifact storage). |
| `internal/pulse` | `PulseIngestServiceServer`, `PulseQueryServiceServer`, incremental daily aggregation, and 3-level (`USER -> APP -> GLOBAL`) background quota `Pruner`. |
| `internal/vault` | `VaultServiceServer` (E2EE zero-knowledge blob upload/download/delete with optimistic locking and per-user quotas). |
| `internal/ecosystem` | `NotifyServiceServer` (live streams, `ntfy` wake-up pings, critical `notify-bot` fallback), `ActivityServiceServer` (live activity cards), and `ActionServiceServer` (event-driven cross-app automation rules). |
| `internal/web` | Embedded Go `html/template` Web UI (`/pass/login`, `/pass/register`, `/pass/consent`, `/pass/device`, `/pass/admin`, `/pulse`), JSON REST API (`/pass/api/v1/*`), and `/healthz` + `/readyz`. |

## Mounted gRPC Services (Single Port `:8080` via `h2c`)

- `oxwald.id.v1.AuthService` (`StartQrLogin` & `PollQrLogin` allow anonymous; all other RPCs require Bearer JWT)
- `oxwald.id.v1.UserService`
- `oxwald.id.v1.GroupsService`
- `oxwald.id.v1.DevicesService`
- `oxwald.id.v1.AppsService`
- `oxwald.id.v1.VaultService`
- `oxwald.pulse.v1.PulseIngestService`
- `oxwald.pulse.v1.PulseQueryService`
- `oxwald.ecosystem.v1.NotifyService`
- `oxwald.ecosystem.v1.ActivityService`
- `oxwald.ecosystem.v1.ActionService`

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8080` | Single-port HTTP/1.1 + gRPC `h2c` listen address |
| `ISSUER_URL` | `https://oxwald.ru/pass` | Public OIDC issuer base URL |
| `PULSE_URL` | `https://oxwald.ru/pulse` | Public OxwaldPulse dashboard URL |
| `NTFY_URL` | `http://ntfy:80` | Self-hosted `ntfy` server base URL |
| `NOTIFY_BOT_URL` | `http://notify-bot.server-services.svc.cluster.local:8080` | Fallback webhook URL for unacked critical security notifications |
| `DATABASE_URL` | `postgres://oxwaldpass:oxwaldpass@localhost:5432/oxwaldpass?sslmode=disable` | PostgreSQL 17 connection DSN |
| `HDD_STORAGE_DIR` | `/mnt/hdd/oxwaldpass` | Local RAID1 HDD mount for Vault blobs and app releases |
| `REDIS_URL` | *(empty)* | Optional Redis URL for multi-replica pub/sub |
| `SIGNING_KEY_SEED` | *(empty)* | Secret seed for AES-256-GCM encryption of Ed25519 private keys in PostgreSQL |
| `WEBAUTHN_IBOOK_ANDROID_SHA256` | OxwaldIBook release certificate | Android signing certificate fingerprint for OxwaldIBook passkeys. Set an empty value to disable OxwaldIBook passkeys. |
| `SESSION_SLIDING_DAYS` | `180` | Refresh token sliding expiration window (days) |
| `ACCESS_TOKEN_TTL_MIN` | `15` | EdDSA JWT access token lifetime (minutes) |
| `OFFLINE_PASSPORT_DAYS` | `30` | Signed offline passport lifetime (days) |
| `PULSE_DEFAULT_GLOBAL_MB` | `2048` | Default global Pulse raw event storage quota (MB) |
| `PULSE_DEFAULT_APP_MB` | `512` | Default per-app Pulse raw event storage quota (MB) |
| `PULSE_DEFAULT_USER_MB` | `512` | Default per-user Pulse raw event storage quota (MB) |
| `VAULT_DEFAULT_USER_MB` | `500` | Default per-user E2EE Vault quota (MB) |
| `OWNER_USERNAME` / `OWNER_EMAIL` / `OWNER_DISPLAY_NAME` / `OWNER_PASSWORD` | *(empty)* | Fallback env vars for `bootstrap-owner` CLI command |
| `HEALTHCHECK_URL` | `http://127.0.0.1:8080/healthz` | Target URL for `healthcheck` CLI command |

## CLI Commands

```bash
# Run HTTP + gRPC server (default subcommand)
oxwaldpass serve

# Apply embedded PostgreSQL migrations and exit
oxwaldpass migrate

# Idempotently create or promote the initial owner account
oxwaldpass bootstrap-owner --username admin --email admin@oxwald.ru --display-name "Owner" --password "..."

# Container healthcheck (exits 0 on HTTP 200 OK, else 1)
oxwaldpass healthcheck
```

## Development & Test Commands

Run inside `server/`:

```powershell
# Static analysis
C:\sdk\go1.24.2\bin\go.exe vet ./...

# Full test suite (no cache)
C:\sdk\go1.24.2\bin\go.exe test -count=1 ./...

# Build binary check
C:\sdk\go1.24.2\bin\go.exe build -o NUL ./cmd/oxwaldpass
```
