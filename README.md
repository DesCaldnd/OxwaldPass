# OxwaldPass

**OxwaldPass** is the unified identity provider, ecosystem hub, and personal analytics service (**OxwaldPulse**) for the self-hosted **Oxwald** app ecosystem.

It combines an OIDC / OAuth 2.1 identity server, device & P2P key directory, end-to-end encrypted sync vault, unified notifications, and a cross-platform Flutter hub app (Android, Linux, Windows, macOS).

---

## Key Capabilities

- **Authentication & SSO:** OAuth 2.1 / OIDC (`Ed25519` JWKS, PKCE `S256`, Device Flow), Passkeys (WebAuthn), QR + Number Matching, optional TOTP 2FA, 1-click local SSO on Android & Desktop, 180-day sliding refresh tokens, and signed 30-day `OfflinePassport` certificates for offline-first apps.
- **Access Tiers:** Strict separation between `ECOSYSTEM` apps (full gRPC/SSO/Pulse/Vault/Groups) and `EXTERNAL` third-party OAuth 2.1 apps (`openid`, `profile`, `email` only).
- **Groups:** Up to 1 **Family** per user and unlimited **Teams** with granular per-app permissions and invite links/QR/codes.
- **Device Registry & P2P:** Hardware-bound `Ed25519`/`X25519` public key directory, real-time revocation stream, and lightweight P2P endpoint discovery.
- **OxwaldPulse:** Privacy-first personal & group usage analytics with daily aggregates, Wrapped summaries, and automatic 3-tier storage quota pruning (global, per-app, per-user).
- **E2E Sync Vault:** Client-side AES-256-GCM encrypted backup & settings sync with optimistic locking.
- **Ecosystem Hub:** App launcher (1-click open for installed apps), "Continue" activity cards, self-hosted `ntfy` notifications with `Event → Action` automations, Share Sheet / Dropzone file routing, and GitHub Releases update center.

---

## Architecture

OxwaldPass builds on two shared ecosystem foundation repositories:

- **`OxwaldApi`** — Protobuf v3 contracts (`oxwald/id/v1`, `oxwald/pulse/v1`, `oxwald/ecosystem/v1`), Go SDK, and Dart/Flutter SDK.
- **`OxwaldDesign`** — Cross-platform Flutter design system (shared dark theme, per-app foreground accents, adaptive Mobile/Desktop layouts).

### Planned Repository Layout

```text
OxwaldPass/
├── design/        # Logo SVG and interactive UI mockups
├── docs/          # Technical specifications (architecture, API, design, hub, integrations)
├── server/        # Go 1.24+ server (HTTP + gRPC h2c), PostgreSQL 17, embedded web UI
├── client/        # Flutter hub app (Android, Linux, Windows, macOS)
└── deploy/        # Self-hosted k3s & Traefik manifests
```

---

## Quick Start

> **Status:** Early development (Phase 1). Specifications and UI mockups are complete; server and client implementation is in progress.

- Preview the UI mockups by opening [design/mockups.html](design/mockups.html) in any modern browser.
- Review the development roadmap in [OVERALL_PLAN.MD](OVERALL_PLAN.MD).

---

## Documentation

- [OVERALL_PLAN.MD](OVERALL_PLAN.MD) — Ecosystem development roadmap
- [docs/TZ-ARCHITECTURE.md](docs/TZ-ARCHITECTURE.md) — Ecosystem architecture, `AppManifest` extensibility, and access tiers
- [docs/TZ-OXWALD-ID.md](docs/TZ-OXWALD-ID.md) — OxwaldPass server, PostgreSQL schema, OxwaldPulse, and Flutter hub specification
- [docs/TZ-OXWALD-API.md](docs/TZ-OXWALD-API.md) — Protobuf contracts, Go SDK, and Dart/Flutter SDK specification
- [docs/TZ-OXWALD-DESIGN.md](docs/TZ-OXWALD-DESIGN.md) — Cross-platform design system specification
- [docs/TZ-INTEGRATIONS.md](docs/TZ-INTEGRATIONS.md) — Per-app integration specifications

---

## License

MIT License — see [LICENSE](LICENSE).
