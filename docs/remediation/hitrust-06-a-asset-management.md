# Inventory of information assets is maintained and reconciled

`HITRUST-06.a-asset-management` · framework **hitrust** · severity **high** · Asset Management

## What this control checks

HITRUST CSF 06.a requires an inventory of information assets, with owners, kept current. Concord verifies a cosigned attestation of the inventory scope, owner assignment, and the reconciliation cadence.

## Why it matters

An accurate asset inventory is the prerequisite for classification, access, and risk decisions.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no asset_management attestation collected
- attestation kind is <value>, expected "asset_management"
- asset_management attestation missing required field: <value>
- asset_management review is overdue (next_review_due=<value>)
- asset_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-06.a-asset-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "06.a"
  hipaa:
  - "164.310(d)(1)"
  nist_800_53:
  - "CM-8"
```
