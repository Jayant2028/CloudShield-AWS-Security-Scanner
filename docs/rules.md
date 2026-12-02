# Detection rule catalog

33 read-only checks. A missing value is not a positive finding. Permissions and collection status are reported separately. Severity is a project-defined priority, not a CVSS score.

| ID | Service | Severity | Check |
|---|---|---|---|
| S3-001 | S3 | Critical | Potential public bucket access |
| S3-002 | S3 | Medium | Bucket-level public access block incomplete |
| S3-003 | S3 | Low | Bucket versioning not enabled |
| S3-004 | S3 | Low | Server access logging not configured |
| S3-005 | S3 | Low | ACLs not disabled |
| IAM-001 | IAM | Critical | Root account has no MFA |
| IAM-002 | IAM | High | Console user has no MFA |
| IAM-003 | IAM | Critical | Root access key exists |
| IAM-004 | IAM | Medium | Password length below 14 |
| IAM-005 | IAM | Low | Password reuse prevention below 24 |
| IAM-006 | IAM | Medium | Active access key older than 90 days |
| IAM-007 | IAM | Low | Multiple active access keys |
| EC2-001 | EC2 | High | SSH or RDP open to the internet |
| EC2-002 | EC2 | High | Database port open to the internet |
| EC2-003 | EC2 | Critical | All protocols open to the internet |
| EC2-004 | EC2 | Medium | Default security group has rules |
| EC2-005 | EC2 | High | IMDSv1 permitted |
| EC2-006 | EC2 | Low | Instance has public IPv4 |
| RDS-001 | RDS | High | Database has a public endpoint |
| RDS-002 | RDS | High | Database storage not encrypted |
| RDS-003 | RDS | Medium | Automated backups disabled |
| RDS-004 | RDS | Low | Deletion protection disabled |
| RDS-005 | RDS | Medium | Minor version upgrades disabled |
| RDS-006 | RDS | Low | Single availability zone |
| EBS-001 | EBS | Medium | Volume is not encrypted |
| EBS-002 | EBS | Medium | Default EBS encryption disabled |
| EBS-003 | EBS | Medium | Snapshot is not encrypted |
| EBS-004 | EBS | Critical | Snapshot shared publicly |
| CT-001 | CloudTrail | High | No active trail detected |
| CT-002 | CloudTrail | Medium | Trail log validation disabled |
| CT-003 | CloudTrail | Medium | No multi-region trail detected |
| CT-004 | CloudTrail | Low | Trail does not use a customer KMS key |
| VPC-001 | VPC | Low | VPC has no active VPC-level flow log |

See the Rule library page for descriptions and remediation guidance.
