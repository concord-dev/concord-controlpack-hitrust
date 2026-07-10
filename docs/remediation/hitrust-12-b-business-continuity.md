# Business continuity plan is documented, exercised, and reviewed

`HITRUST-12.b-business-continuity` · framework **hitrust** · severity **medium** · Business Continuity & DR

## What this control checks

HITRUST CSF 12.b requires a documented, exercised business-continuity plan. Concord verifies a cosigned attestation of the continuity plan, exercise results, and review cadence.

## Why it matters

Continuity planning is what keeps sensitive services (and their security) available through disruption.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no business_continuity attestation collected
- attestation kind is <value>, expected "business_continuity"
- business_continuity attestation missing required field: <value>
- business_continuity review is overdue (next_review_due=<value>)
- business_continuity review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-12.b-business-continuity
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "12.b"
  hipaa:
  - "164.308(a)(7)(i)"
  nist_800_53:
  - "CP-2"
```
