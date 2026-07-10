# Annual risk assessment is conducted on systems handling sensitive data

`HITRUST-03.c-risk-assessment` · framework **hitrust** · severity **high** · Risk Management

## What this control checks

HITRUST CSF 03.c requires periodic risk assessments of systems handling sensitive data. Concord verifies a cosigned attestation of the assessment scope, methodology, and how findings are tracked to closure.

## Why it matters

Risk assessment is the foundational HIPAA/HITRUST control every remediation priority flows from.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no risk_assessment attestation collected
- attestation kind is <value>, expected "risk_assessment"
- risk_assessment attestation missing required field: <value>
- risk_assessment review is overdue (next_review_due=<value>)
- risk_assessment review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-03.c-risk-assessment
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "03.c"
  hipaa:
  - "164.308(a)(1)(ii)(A)"
  nist_800_53:
  - "RA-3"
```
