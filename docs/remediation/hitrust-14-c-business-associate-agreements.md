# Business associate agreements are signed and current

`HITRUST-14.c-business-associate-agreements` · framework **hitrust** · severity **high** · Third-Party Security

## What this control checks

HITRUST CSF 14.c requires signed, current business associate agreements. Concord verifies a cosigned attestation of BAA coverage across associates, the required clauses, and renewal tracking.

## Why it matters

A missing or expired BAA is a direct HIPAA violation and leaves ePHI sharing ungoverned.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no business_associate_agreements attestation collected
- attestation kind is <value>, expected "business_associate_agreements"
- business_associate_agreements attestation missing required field: <value>
- business_associate_agreements review is overdue (next_review_due=<value>)
- business_associate_agreements review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-14.c-business-associate-agreements
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "14.c"
  hipaa:
  - "164.308(b)(1)"
  - "164.314(a)(1)"
  nist_800_53:
  - "SA-9"
```
