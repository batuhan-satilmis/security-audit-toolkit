# security-audit-toolkit

[![CI](https://github.com/batuhan-satilmis/security-audit-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/batuhan-satilmis/security-audit-toolkit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

> Python toolkit that evaluates Microsoft 365 and AWS IAM configuration against **CIS Benchmarks** and **NIST CSF** controls, then writes a prioritized remediation report.

```
$ audit-toolkit list-checks
[m365]
  m365.mfa_admins_enforced                 MFA enforced for all directory-role admins
  m365.legacy_auth_disabled                Legacy authentication blocked tenant-wide
  m365.guest_invite_restricted             Guest invitations restricted to admins / Guest Inviters
  m365.user_app_registration_restricted    Non-admin users cannot register applications in Entra ID
  m365.user_consent_to_apps_restricted     User consent to OAuth apps restricted to verified publishers
[aws_iam]
  aws_iam.root_mfa                         Root account has MFA enabled
  aws_iam.no_root_access_keys              Root account has no active access keys
  aws_iam.unused_users                     No IAM user with console access has been unused for 90+ days

$ audit-toolkit run --out report.md
Report written to report.md
```

## Status

Version 0.1.0. Eight checks in two modules, covered by 58 unit tests that run in CI on Python 3.11 and 3.12.

`audit-toolkit run` currently evaluates the bundled sample configuration snapshots in `src/audit/fixtures.py`, so the whole pipeline (checks, severity scoring, report rendering) can be exercised without credentials. Collectors that pull live configuration from Microsoft Graph and AWS are the next step and are not implemented yet. The `--config` flag is accepted and reserved for them.

## What it does

Each check receives a configuration snapshot (a plain dictionary shaped like the provider's API response), evaluates one rule, and returns findings. The report contains:

- Pass or fail per check
- Severity (info, low, medium, high, critical)
- The CIS control and NIST CSF subcategory the check maps to
- Evidence: the specific users, policies, or settings that failed
- A specific remediation step for every failure, with vendor references
- An executive summary with a posture score and counts by severity

See [examples/sample-report.md](./examples/sample-report.md) for the output of a full run.

## Why it exists

A first look at a small organization's security posture keeps asking the same identity questions. Is MFA enforced for every admin? Is legacy authentication blocked? Who can register or consent to OAuth apps? Is the AWS root account locked down? I wanted those questions written as code with tests, and I wanted the output to be a report that a non-specialist can act on, not a list of raw findings.

It is **not** a replacement for [Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite), or AWS Security Hub. Those are excellent and far broader. This is a small, opinionated tool with two goals:

- Every check explains itself: what it looks at, why it matters, and how to fix a failure.
- Every check maps to CIS and NIST CSF, the two baselines small organizations are most often asked about.

## Install

```bash
pip install -e ".[dev]"
```

Requires Python 3.11+.

## Run

```bash
audit-toolkit list-checks
audit-toolkit show-check m365.legacy_auth_disabled
audit-toolkit run --out report.md
audit-toolkit run --format json --include-passing
pytest -q
```

## What it checks

### `m365`: Microsoft 365 / Entra ID

| Check ID | What it verifies | Mapping |
|---|---|---|
| `m365.mfa_admins_enforced` | Every directory-role admin is covered by an MFA-enforcing Conditional Access policy | CIS 1.1.1 / NIST PR.AC-1 |
| `m365.legacy_auth_disabled` | Legacy authentication is blocked tenant-wide | CIS 1.2.1 / NIST PR.AC-7 |
| `m365.guest_invite_restricted` | Guest invitations are restricted to admins and Guest Inviters | CIS 5.1 / NIST PR.AC-4 |
| `m365.user_app_registration_restricted` | Non-admin users cannot register applications (illicit consent grant surface, MITRE T1528) | CIS 5.1.3 / NIST PR.AC-4 |
| `m365.user_consent_to_apps_restricted` | User consent to OAuth apps is restricted to verified publishers | CIS 5.1.5 / NIST PR.AC-4 |

### `aws_iam`: AWS IAM

| Check ID | What it verifies | Mapping |
|---|---|---|
| `aws_iam.root_mfa` | The root account has MFA enabled | CIS 1.5 / NIST PR.AC-1 |
| `aws_iam.no_root_access_keys` | The root account has no active access keys | CIS 1.4 |
| `aws_iam.unused_users` | No IAM user with console access has been unused for 90 days or more | CIS 1.12 / NIST PR.AC-1 |

## Roadmap

- Live collectors: Microsoft Graph for `m365`, boto3 for `aws_iam`, driven by an `audit.yaml` file.
- More checks: unified audit log and password policy for `m365`; console-user MFA and wildcard-resource policies for `aws_iam`.
- A Supabase / Postgres module for row-level security posture.

## Architecture

```
src/audit/
  cli.py            argparse entry point (list-checks, show-check, run)
  findings.py       Finding dataclass, severity, CIS and NIST metadata
  fixtures.py       sample configuration snapshots used by `run` and the tests
  report.py         Markdown and JSON renderers
  checks/
    base.py         abstract Check class
    m365.py         Microsoft 365 / Entra ID checks
    aws_iam.py      AWS IAM checks
tests/
  test_findings.py
  test_m365_checks.py
```

Adding a check takes about 30 lines: subclass `Check`, implement `evaluate(context) -> list[Finding]`, and register it in the module's `CHECKS` list.

## Contributing

Issues and pull requests are welcome, especially new checks.

## License

MIT
