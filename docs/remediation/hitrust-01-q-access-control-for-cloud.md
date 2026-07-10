# Cloud account access is controlled and monitored

`HITRUST-01.q-access-control-for-cloud` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.q requires cloud account access to be controlled and monitored. Concord verifies a cosigned attestation of the cloud IAM policy, access monitoring, and the periodic review process.

## Why it matters

Cloud admin credentials are high-value targets; controlled, monitored access is essential to prevent takeover.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no cloud_access_control attestation collected
- attestation kind is <value>, expected "cloud_access_control"
- cloud_access_control attestation missing required field: <value>
- cloud_access_control review is overdue (next_review_due=<value>)
- cloud_access_control review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.q-access-control-for-cloud
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.q"
  hipaa:
  - "164.312(a)(1)"
  nist_800_53:
  - "AC-2"
  - "AC-6"
```
