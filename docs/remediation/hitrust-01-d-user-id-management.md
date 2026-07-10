# Unique user IDs are issued and managed throughout their lifecycle

`HITRUST-01.d-user-id-management` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.d requires unique user identifiers managed across their full lifecycle. Concord verifies a cosigned attestation of the unique-ID policy, the identity lifecycle process, and the prohibition on shared accounts.

## Why it matters

Without unique IDs, actions cannot be attributed to individuals and audit trails are meaningless.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no user_id_management attestation collected
- attestation kind is <value>, expected "user_id_management"
- user_id_management attestation missing required field: <value>
- user_id_management review is overdue (next_review_due=<value>)
- user_id_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.d-user-id-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.d"
  hipaa:
  - "164.312(a)(2)(i)"
  nist_800_53:
  - "IA-4"
```
