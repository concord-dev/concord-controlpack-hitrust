# Information is classified by sensitivity and criticality

`HITRUST-06.c-classification-of-information` · framework **hitrust** · severity **high** · Asset Management

## What this control checks

HITRUST CSF 06.c requires information to be classified by sensitivity and criticality. Concord verifies a cosigned attestation of the classification scheme, the criteria, and per-level handling rules.

## Why it matters

Classification drives protection decisions; without it, sensitive data is treated like everything else.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no information_classification attestation collected
- attestation kind is <value>, expected "information_classification"
- information_classification attestation missing required field: <value>
- information_classification review is overdue (next_review_due=<value>)
- information_classification review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-06.c-classification-of-information
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "06.c"
  hipaa:
  - "164.308(a)(4)"
  nist_800_53:
  - "RA-2"
```
