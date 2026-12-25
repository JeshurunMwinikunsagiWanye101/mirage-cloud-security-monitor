"""Policy-as-code rule engine over synthetic Terraform-JSON-style configs.

Input shape (offline, synthetic)::
    {"resources": [{"type": "aws_s3_bucket", "name": "data", "attrs": {...}}, ...]}

Rules are deliberately transparent dict checks. Compliance labels reference
generic CIS-style control families for orientation only — this tool does not
certify compliance with any provider or standard.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

SEVERITY_WEIGHTS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
FINDING_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"REMEDIATED"},
    "REMEDIATED": {"VERIFIED"},
    "VERIFIED": set(),
}
ADMIN_PORTS = {22, 3389}


class DomainError(ValueError):
    pass


def _finding(rule_id: str, title: str, severity: str, resource: str,
             recommendation: str, compliance: str) -> dict[str, str]:
    return {"rule_id": rule_id, "title": title, "severity": severity,
            "resource": resource, "recommendation": recommendation, "compliance": compliance}


def _resources(config: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(config, dict):
        raise DomainError("Configuration must be a JSON object")
    resources = config.get("resources")
    if not isinstance(resources, list) or not resources:
        raise DomainError("Configuration must contain a non-empty 'resources' list")
    if len(resources) > 500:
        raise DomainError("Too many resources (max 500)")
    cleaned: list[dict[str, Any]] = []
    for item in resources:
        if not isinstance(item, dict) or "type" not in item:
            raise DomainError("Each resource needs at least a 'type'")
        cleaned.append({
            "type": str(item.get("type", "")),
            "name": str(item.get("name", "unnamed")),
            "attrs": item.get("attrs") if isinstance(item.get("attrs"), dict) else {},
        })
    return cleaned


def evaluate_config(config: dict[str, Any]) -> dict[str, Any]:
    """Evaluate all rules; return findings, summary counts, and posture score."""
    resources = _resources(config)
    findings: list[dict[str, str]] = []

    for res in resources:
        rtype, name, attrs = res["type"], res["name"], res["attrs"]
        label = f"{rtype}.{name}"

        if rtype == "aws_s3_bucket":
            if attrs.get("acl") == "public-read" or attrs.get("public_access") is True:
                findings.append(_finding(
                    "S3_PUBLIC", "S3 bucket is publicly accessible", "HIGH", label,
                    "Block public access (BlockPublicAcls/BlockPublicPolicy) and use least-privilege bucket policies.",
                    "CIS: S3 block public access"))
            if attrs.get("block_public_acls") is False:
                findings.append(_finding(
                    "S3_PUBLIC_ACLS", "S3 BlockPublicAcls disabled", "MEDIUM", label,
                    "Enable S3 Block Public Access account/bucket settings.",
                    "CIS: S3 block public access"))
            if not attrs.get("server_side_encryption"):
                findings.append(_finding(
                    "S3_NO_ENCRYPTION", "S3 bucket default encryption not enabled", "MEDIUM", label,
                    "Enable default encryption (SSE-S3 or SSE-KMS) for the bucket.",
                    "CIS: encryption in transit/at rest"))

        if rtype in {"aws_ebs_volume", "aws_rds_cluster", "aws_db_instance"} and attrs.get("encrypted") is not True:
            findings.append(_finding(
                "STORAGE_NO_ENCRYPTION", f"{rtype} encryption is not enabled", "MEDIUM", label,
                "Enable encryption at rest for storage resources.",
                "CIS: storage encryption"))
        if rtype in {"aws_db_instance", "aws_rds_cluster"} and attrs.get("publicly_accessible") is True:
            findings.append(_finding(
                "DB_PUBLIC", "Database is publicly accessible", "HIGH", label,
                "Disable public accessibility; place databases in private subnets behind security groups.",
                "CIS: network exposure"))

        if rtype == "aws_security_group":
            for rule in attrs.get("ingress") or []:
                if not isinstance(rule, dict):
                    continue
                cidr = str(rule.get("cidr", ""))
                port = rule.get("from_port")
                if cidr in {"0.0.0.0/0", "::/0"}:
                    severity = "CRITICAL" if port in ADMIN_PORTS else "MEDIUM"
                    findings.append(_finding(
                        "SG_OPEN_INGRESS",
                        f"Security group allows ingress from the internet (port {port})",
                        severity, label,
                        "Restrict ingress to known CIDRs / bastion / SSM; never expose admin ports to 0.0.0.0/0.",
                        "CIS: network-level access control"))

        if rtype in {"aws_iam_policy", "aws_iam_role_policy"}:
            actions = attrs.get("actions") or []
            resources_attr = attrs.get("resources") or []
            if "*" in actions or "*" in resources_attr:
                findings.append(_finding(
                    "IAM_WILDCARD", "IAM policy uses wildcard actions/resources", "HIGH", label,
                    "Scope policies to specific actions and resource ARNs (least privilege); avoid '*'.",
                    "CIS: IAM least privilege"))
        if rtype == "aws_iam_user" and attrs.get("mfa_enabled") is not True:
            findings.append(_finding(
                "IAM_NO_MFA", "IAM user without MFA enabled", "MEDIUM", label,
                "Require MFA for human users; prefer short-lived credentials/roles.",
                "CIS: MFA"))

        if rtype in {"aws_cloudtrail", "aws_vpc_flow_logs"} and attrs.get("enabled") is not True:
            findings.append(_finding(
                "LOGGING_DISABLED", f"{rtype} logging is not enabled", "MEDIUM", label,
                "Enable the log source and ship logs to a monitored, access-controlled destination.",
                "CIS: logging and monitoring"))
        if rtype == "aws_kms_key" and attrs.get("rotation_enabled") is not True:
            findings.append(_finding(
                "KMS_NO_ROTATION", "KMS key rotation disabled", "LOW", label,
                "Enable automatic annual key rotation where supported.",
                "CIS: key management"))

        if not attrs.get("tags"):
            findings.append(_finding(
                "MISSING_TAGS", "Resource has no ownership tags", "LOW", label,
                "Tag resources with owner/environment for inventory and accountability.",
                "CIS: inventory and asset management"))

    by_severity = Counter(f["severity"] for f in findings)
    deduction = sum(SEVERITY_WEIGHTS.get(s, 0) * n for s, n in by_severity.items())
    return {
        "resource_count": len(resources),
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": dict(by_severity),
        "posture_score": max(0, 100 - deduction),
    }


def validate_finding_transition(current: str, new_status: str) -> None:
    if current not in FINDING_TRANSITIONS:
        raise DomainError(f"Unknown finding status: {current}")
    if new_status not in FINDING_TRANSITIONS:
        raise DomainError(f"Unknown target status: {new_status}")
    if new_status not in FINDING_TRANSITIONS[current]:
        raise DomainError(f"Invalid transition {current} -> {new_status}")
