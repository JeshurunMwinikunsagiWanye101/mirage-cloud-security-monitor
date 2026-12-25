# Limitations & Future Improvements — P07

- Rules evaluate a simplified Terraform-JSON-shaped document, not real HCL plans or live cloud state; attribute names follow common AWS conventions.
- No drift detection, continuous monitoring, or provider API integration (by design — offline lab tool).
- Posture score weights are transparent but heuristic; teams should tune them.
- Single-node SQLite; minimal dashboard.
- Future: HCL parsing via `python-hcl2`, OPA/Rego policy packs, multi-provider resources (Azure/GCP), trend history charts.
