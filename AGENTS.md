# OxwaldPass

OxwaldPass is the account and ecosystem hub. The same Go binary serves identity, OxwaldPulse, the embedded web UI, and gRPC.

- `server/` contains the Go server. See `server/AGENTS.md` for packages and commands.
- `client/` contains the Flutter hub for Android, Windows, and Linux. See `client/AGENTS.md` for platform integration and test commands.
- `deploy/k3s/` contains the deployment manifests. Keep cluster credentials and signing material in Kubernetes and GitHub Secrets.
- `design/` contains the approved mobile and desktop mockups. Native UI uses OxwaldDesign.

Run the server and client checks from their respective directories. Keep the public `/pass`, `/pulse`, and `/ntfy` routes and existing protobuf package names compatible. Submit changes to `main` through a pull request.
