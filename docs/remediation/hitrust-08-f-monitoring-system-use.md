# Monitoring detects unauthorised information processing activities

`HITRUST-08.f-monitoring-system-use` · framework **hitrust** · severity **high** · Network & Operations Management

## What this control checks

HITRUST CSF 08.f requires monitoring to detect unauthorised information-processing activities. Concord verifies a cosigned attestation of monitoring coverage, alerting, and the review process.

## Why it matters

Unmonitored systems are where breaches dwell undetected for months; monitoring shrinks dwell time.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no system_monitoring attestation collected
- attestation kind is <value>, expected "system_monitoring"
- system_monitoring attestation missing required field: <value>
- system_monitoring review is overdue (next_review_due=<value>)
- system_monitoring review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-08.f-monitoring-system-use
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "08.f"
  hipaa:
  - "164.308(a)(1)(ii)(D)"
  nist_800_53:
  - "SI-4"
  - "AU-6"
```
