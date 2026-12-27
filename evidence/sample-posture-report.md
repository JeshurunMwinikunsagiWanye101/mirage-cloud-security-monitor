# Cloud Security Posture Report — Synthetic import — insecure.json

- Source: insecure.json | Resources evaluated: 7
- Posture score: 0/100 | Created: 2026-12-27T01:56:33Z

## Findings (offline synthetic evaluation)
- [HIGH] S3_PUBLIC: S3 bucket is publicly accessible (aws_s3_bucket.public-data, status=VERIFIED)
  Remediation: Block public access (BlockPublicAcls/BlockPublicPolicy) and use least-privilege bucket policies. | Mapping: CIS: S3 block public access
- [MEDIUM] S3_PUBLIC_ACLS: S3 BlockPublicAcls disabled (aws_s3_bucket.public-data, status=OPEN)
  Remediation: Enable S3 Block Public Access account/bucket settings. | Mapping: CIS: S3 block public access
- [MEDIUM] S3_NO_ENCRYPTION: S3 bucket default encryption not enabled (aws_s3_bucket.public-data, status=OPEN)
  Remediation: Enable default encryption (SSE-S3 or SSE-KMS) for the bucket. | Mapping: CIS: encryption in transit/at rest
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_s3_bucket.public-data, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [MEDIUM] STORAGE_NO_ENCRYPTION: aws_db_instance encryption is not enabled (aws_db_instance.prod-db, status=OPEN)
  Remediation: Enable encryption at rest for storage resources. | Mapping: CIS: storage encryption
- [HIGH] DB_PUBLIC: Database is publicly accessible (aws_db_instance.prod-db, status=OPEN)
  Remediation: Disable public accessibility; place databases in private subnets behind security groups. | Mapping: CIS: network exposure
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_db_instance.prod-db, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [CRITICAL] SG_OPEN_INGRESS: Security group allows ingress from the internet (port 22) (aws_security_group.bastion-sg, status=OPEN)
  Remediation: Restrict ingress to known CIDRs / bastion / SSM; never expose admin ports to 0.0.0.0/0. | Mapping: CIS: network-level access control
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_security_group.bastion-sg, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [HIGH] IAM_WILDCARD: IAM policy uses wildcard actions/resources (aws_iam_policy.admin-wildcard, status=OPEN)
  Remediation: Scope policies to specific actions and resource ARNs (least privilege); avoid '*'. | Mapping: CIS: IAM least privilege
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_iam_policy.admin-wildcard, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [MEDIUM] IAM_NO_MFA: IAM user without MFA enabled (aws_iam_user.svc-account, status=OPEN)
  Remediation: Require MFA for human users; prefer short-lived credentials/roles. | Mapping: CIS: MFA
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_iam_user.svc-account, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [MEDIUM] LOGGING_DISABLED: aws_cloudtrail logging is not enabled (aws_cloudtrail.main-trail, status=OPEN)
  Remediation: Enable the log source and ship logs to a monitored, access-controlled destination. | Mapping: CIS: logging and monitoring
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_cloudtrail.main-trail, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management
- [LOW] KMS_NO_ROTATION: KMS key rotation disabled (aws_kms_key.data-key, status=OPEN)
  Remediation: Enable automatic annual key rotation where supported. | Mapping: CIS: key management
- [LOW] MISSING_TAGS: Resource has no ownership tags (aws_kms_key.data-key, status=OPEN)
  Remediation: Tag resources with owner/environment for inventory and accountability. | Mapping: CIS: inventory and asset management

Disclaimer: synthetic offline rules only; this report does not prove compliance with any cloud provider's requirements.
