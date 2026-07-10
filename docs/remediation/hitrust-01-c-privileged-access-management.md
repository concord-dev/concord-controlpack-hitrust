# Privileged access is granted on a least-privilege basis and audited

`HITRUST-01.c-privileged-access-management` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.c requires privileged access to be granted on least privilege and regularly audited. Concord verifies a cosigned attestation of the least-privilege granting process, the approval workflow, and the access-review cadence.

## Why it matters

Excess standing privilege is the difference between a contained incident and a full compromise.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no privileged_access_management attestation collected
- attestation kind is <value>, expected "privileged_access_management"
- privileged_access_management attestation missing required field: <value>
- privileged_access_management review is overdue (next_review_due=<value>)
- privileged_access_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.c-privileged-access-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.c"
  hipaa:
  - "164.308(a)(4)"
  nist_800_53:
  - "AC-6"
```
