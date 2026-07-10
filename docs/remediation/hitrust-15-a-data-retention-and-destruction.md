# Data retention and destruction follows policy and regulation

`HITRUST-15.a-data-retention-and-destruction` · framework **hitrust** · severity **medium** · Data Retention & Destruction

## What this control checks

HITRUST CSF 15.a requires data retention and destruction to follow policy and regulation. Concord verifies a cosigned attestation of the retention schedule, destruction methods, and regulatory alignment.

## Why it matters

Over-retained data expands breach blast radius and violates minimisation and retention obligations.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no data_retention_destruction attestation collected
- attestation kind is <value>, expected "data_retention_destruction"
- data_retention_destruction attestation missing required field: <value>
- data_retention_destruction review is overdue (next_review_due=<value>)
- data_retention_destruction review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-15.a-data-retention-and-destruction
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "15.a"
  hipaa:
  - "164.316(b)(2)(i)"
  nist_800_53:
  - "SI-12"
  - "MP-6"
```
