# Security — Cloud Security Monitor (P07)

- Offline/synthetic only: the tool never contacts AWS/Azure/GCP, holds no cloud credentials, and executes no infrastructure code.
- Import payloads are schema-validated and size-capped (`CLOUD_MAX_CONFIG_BYTES`, default 2 MiB); resource count capped at 500.
- PBKDF2 password hashing; session tokens stored as digests; RBAC (viewer read-only); audit trail on imports/transitions.
- Parameterized SQL; dashboard HTML escapes stored values.
- **No compliance claim:** rule families map findings to generic CIS-style control families for orientation. A clean score on synthetic rules does NOT prove compliance with any provider's requirements — real assurance needs provider-native tooling (e.g. AWS Config/Security Hub) run by the account owner.
- Demo passwords are lab defaults; override via `.env` outside a lab.
