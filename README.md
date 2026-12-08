# tf-guardrail

A small Terraform security scanner for AWS. It reads `.tf` files, flags misconfigurations before they are
deployed, writes SARIF for GitHub code scanning, and exits non-zero so a pull request can be blocked.

It pairs with [Cloud Sentinel](https://github.com/hirveyash/cloud-sentinel-soc): Cloud Sentinel detects and responds
to problems in running clouds, tf-guardrail stops risky infrastructure before it ships.

![tf-guardrail scanning the insecure sample: 15 findings, exit code 1](docs/scan-output.png)

## In a pull request

A pull request that opens SSH to the internet fails the build, and the finding is annotated with its rule ID and line.
The screenshot is the real run of [demo PR #1](https://github.com/hirveyash/tf-guardrail/pull/1).

![GitHub Actions run failing with a TFG-SG-001 annotation on examples/secure/main.tf line 31](docs/blocked-pr.png)

## Use

```bash
pip install -r requirements.txt
python tf_guardrail.py PATH [--sarif out.sarif] [--fail-on error|warning|none]
python -m pytest
```

`--fail-on` defaults to `error`. The workflow in `.github/workflows/guardrail.yml` requires `examples/secure` to pass,
uploads its SARIF report to the Security tab, requires `examples/insecure` to fail, then runs the tests. Inside GitHub
Actions the scanner also prints inline annotations.

## Rules (15)

| ID | Finding | Severity | NIST 800-53 |
|----|---------|----------|-------------|
| TFG-S3-001 | S3 bucket ACL allows public access | error | AC-3, AC-6 |
| TFG-S3-002 | S3 bucket has no server-side encryption | warning | SC-28 |
| TFG-S3-003 | S3 bucket has no public access block | warning | AC-3, AC-4 |
| TFG-SG-001 | Security group opens SSH to the internet | error | SC-7, AC-4 |
| TFG-SG-002 | Security group opens RDP to the internet | error | SC-7, AC-4 |
| TFG-SG-003 | Security group allows all ports from the internet | error | SC-7, AC-4 |
| TFG-EBS-001 | EBS volume not encrypted | warning | SC-28 |
| TFG-RDS-001 | RDS storage not encrypted | warning | SC-28 |
| TFG-RDS-002 | RDS publicly accessible | error | SC-7, AC-3 |
| TFG-RDS-003 | RDS password hardcoded | error | IA-5 |
| TFG-IAM-001 | IAM policy `Action: *` on `Resource: *` | error | AC-6 |
| TFG-CT-001 | CloudTrail log file validation off | warning | AU-9, AU-10 |
| TFG-KMS-001 | KMS key rotation off | warning | SC-12 |
| TFG-EC2-001 | EC2 does not require IMDSv2 | warning | AC-3, SC-7 |
| TFG-PROV-001 | AWS provider has hardcoded credentials | error | IA-5 |

The control mappings are my own reading of NIST SP 800-53 and have not been audited.

## Limits

- AWS only, and only the resource shapes listed above. Modules, `count`/`for_each` and values computed from
  variables are not evaluated, so a risky value hidden behind a variable is not flagged.
- The IAM rule matches policy text with a regex, not a parsed policy (see the `shortcut:` comment in the code).
- Findings point at the start of the resource block, not the exact attribute line.
- The sample credentials in `examples/insecure` are fake.
