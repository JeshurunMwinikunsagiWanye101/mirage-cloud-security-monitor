# Architecture — Cloud Security Monitor (P07)

```mermaid
flowchart LR
    CFG[Synthetic Terraform-JSON<br/>data/*.json] --> API[POST /api/assessments/import]
    API --> ENG[domain.py rule engine<br/>10 rule families]
    ENG --> DB[(SQLite<br/>assessments · findings · users · audit)]
    API --> REP[Markdown posture report]
    UI[Dashboard /] --> DB
```

## Modules
| Module | Responsibility |
|---|---|
| `domain.py` | Pure rule engine + posture scoring + finding lifecycle |
| `app.py` | Import API, findings, stats, reports, dashboard; RBAC; audit |
| `db.py` / `security.py` / `config.py` | SQLite schema; PBKDF2/sessions; env config |

## Trust boundaries
- Configuration documents are caller-supplied data, validated and size-capped; they are never executed (no Terraform apply, no provider calls).
- Compliance labels are generic CIS-style families for orientation; the tool claims no provider certification.
