*This is the description from before December 29, 2026. The project is at rest and nothing here is on sale.*

# InfraLantern

> InfraLantern was called TerraformGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Command ids still start with `terraformguard` and ignore comments still start with `tfguard-disable`, so you do not need to change anything. InfraLantern is our own tool. It is not made or endorsed by HashiCorp.

> **Interactive Browser Playground (zero egress):** https://loaitayem.github.io/terraformguard-hcl-audit/
> **Free launch edition (v1.0.0):** Every free-tier Terraform HCL & IAM check (TG-000 through TG-015) runs 100% offline. Pro license checkout is opening soon — see this repository for release updates.


InfraLantern audits Terraform HCL and cloud IAM in VS Code. Open a .tf or
.tfvars file to see diagnostics in Problems, or run **InfraLantern: Audit
Active File and Module** for the 0–100 posture score and letter grade. Free
auditing runs locally without Terraform, npm packages, cloud credentials, or
network access.

Within a workspace, the command checks the active file and sibling .tf files,
using unsaved editor text when available. It follows direct references to S3
access, versioning, logging and VPC flow-log resources in the same directory.
Files over 1 MiB and modules beyond the 8 MiB or 256-file scan limits are
reported as skipped on command invocation. Outside a workspace, it checks the
active document alone.

## Rules

| Rule | Check |
| --- | --- |
| TG-000 | HCL syntax and location reporting |
| TG-001 | Public ingress on sensitive ports in AWS, GCP and Azure |
| TG-002 | AWS IAM wildcards and broad GCP project roles |
| TG-003 | Public S3 ACLs and the four public access block flags |
| TG-004 | Disabled or omitted encryption settings on AWS EBS, EFS and RDS |
| TG-005 | Public AWS or Azure database access |
| TG-006 | EC2 instance and launch template IMDSv2 requirements |
| TG-007 | Credential-shaped literals and hardcoded secret values |
| TG-008 | Terraform and provider version bounds |
| TG-009 | Local state and S3 state encryption and DynamoDB locking |
| TG-010 | RDS deletion protection disabled or omitted, zero backup retention or omitted instance retention, and skipped final snapshots |
| TG-011 | Legacy TLS policies and HTTP listeners without HTTPS redirects |
| TG-012 | S3 versioning, access logging and CloudTrail safeguards |
| TG-013 | Automatic KMS key rotation |
| TG-014 | Unrestricted egress, default security groups and VPC flow logs |
| TG-015 | Sensitive Terraform variable declarations |

Use a standalone # tfguard-disable-next-line TG-014 to suppress that rule at
the next physical line, or # tfguard-disable-file TG-008 for that file.
Comma-separated or space-separated rule IDs and // line comments also work.
Syntax diagnostics always appear. For TG-014, an egress comment on the rule
line or directly above can document an egress exception.

The score starts at 100 and deducts 51 for each syntax error, 25 for each
critical finding, 15 for high, 8 for medium and 3 for low, with a floor of 0.
Grades A, B, C and D begin at 90, 80, 70 and 60, respectively.

The scanner reads declared configuration. Use Terraform plans and runtime
checks to resolve remote modules, provider defaults, permissions, billing and
compliance. Unknown values may require manual review. The state
check follows the DynamoDB locking requirement of this rule set. The database
recovery check reports explicit risky settings regardless of environment name.

## Pro

A configured build validates a Polar license over HTTPS before each Pro
command. Core linting stays available offline. The key is stored in VS Code
SecretStorage. Explicit license validation sends only the key and two Polar IDs. The bundled placeholders keep purchase and license
activation disabled until release configuration supplies the Polar IDs and
checkout URL.

Pro previews insertion-only diffs for unused variables missing sensitive
annotations and rotation on eligible KMS keys. The preview is withheld when syntax errors
exist. It uses an alias and omits source context, so review the insertions in
the original file before applying them. Inline blocks and CR-only line endings
are skipped. Pro reports open as untitled SARIF, CSV or Markdown documents
for review and saving. Outputs use ordinal file aliases in sorted module path
order and omit source excerpts and Terraform values.

Install the local package via **Extensions: Install from VSIX…**. This
extension was built with AI assistance. Free to use, not to resell: see `LICENSE`.

## Also from the same maker

GuardSuite runs six other offline audits (env files, OpenAPI, GitHub Actions, Dockerfiles, SQL migrations, Kubernetes) over a whole repository with CI gates and report files. Free in-browser playground: https://loaitayem.github.io/guardsuite-cli/ .

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
