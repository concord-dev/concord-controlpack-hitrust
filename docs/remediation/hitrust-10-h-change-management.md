# Changes to systems are subject to formal change-management

`HITRUST-10.h-change-management` · framework **hitrust** · severity **high** · Vulnerability & Change Management

## What this control checks

HITRUST CSF 10.h requires system changes to follow formal change management. Concord verifies a cosigned attestation of the change process, approval gates, and rollback procedure.

## Why it matters

Unmanaged changes cause both outages and silent security regressions; change control is the guardrail.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no change_management attestation collected
- attestation kind is <value>, expected "change_management"
- change_management attestation missing required field: <value>
- change_management review is overdue (next_review_due=<value>)
- change_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-10.h-change-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "10.h"
  hipaa:
  - "164.308(a)(8)"
  nist_800_53:
  - "CM-3"
```
