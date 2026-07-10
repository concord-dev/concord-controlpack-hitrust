# Network access is restricted based on need-to-know and least privilege

`HITRUST-01.j-network-access-restrictions` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.j requires network access to be restricted per need-to-know and least privilege. Concord verifies a cosigned attestation of the segmentation policy, the network access rules, and the review process.

## Why it matters

Flat, permissive networks let a single foothold reach sensitive data; restriction contains lateral movement.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no network_access_restriction attestation collected
- attestation kind is <value>, expected "network_access_restriction"
- network_access_restriction attestation missing required field: <value>
- network_access_restriction review is overdue (next_review_due=<value>)
- network_access_restriction review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.j-network-access-restrictions
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.j"
  hipaa:
  - "164.312(a)(1)"
  nist_800_53:
  - "AC-3"
  - "SC-7"
```
