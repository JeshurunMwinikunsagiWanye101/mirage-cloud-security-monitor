# Security — Cloud Security Monitor (P07)

- Offline/synthetic only: the tool never contacts AWS/Azure/GCP, holds no cloud credentials, and executes no infrastructure code.
- Import payloads are schema-validated and size-capped (`CLOUD_MAX_CONFIG_BYTES`, default 2 MiB); resource count capped at 500.
- PBKDF2 password hashing; session tokens stored as digests; RBAC (viewer read-only); audit trail on imports/transitions.
- Parameterized SQL; dashboard HTML escapes stored values.
- **No compliance claim:** rule families map findings to generic CIS-style control families for orientation. A clean score on synthetic rules does NOT prove compliance with any provider's requirements — real assurance needs provider-native tooling (e.g. AWS Config/Security Hub) run by the account owner.
- Demo passwords are lab defaults; override via `.env` outside a lab.

## Post-audit hardening (SEC-01/SEC-02)

- No coded default credentials: seed passwords must come from environment variables; create_app fails fast before opening the database if unset.
- Sessions expire (CLOUD_SESSION_TTL_SECONDS, default 28800, bounded 60..604800) and are enforced on every authenticated request; legacy tokens without expiry are rejected.
- Login throttling: CLOUD_LOGIN_MAX_ATTEMPTS consecutive failures (default 5) lock the account for CLOUD_LOGIN_LOCKOUT_SECONDS (default 300) with HTTP 429.


Deployment scope: throttling state is per-process; run a single instance (documented lab scope). Multi-instance deployments would need a shared throttle store.

