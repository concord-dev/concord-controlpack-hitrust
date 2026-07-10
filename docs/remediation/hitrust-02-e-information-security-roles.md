# Information security roles and responsibilities are formally assigned

`HITRUST-02.e-information-security-roles` · framework **hitrust** · severity **medium** · Endpoint Protection & Awareness

## What this control checks

HITRUST CSF 02.e requires information security roles and responsibilities to be defined and assigned. Concord verifies a cosigned attestation of the defined roles, their responsibilities, and authority assignment.

## Why it matters

Unassigned roles leave controls unowned; named accountability is a HITRUST baseline expectation.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no security_roles attestation collected
- attestation kind is <value>, expected "security_roles"
- security_roles attestation missing required field: <value>
- security_roles review is overdue (next_review_due=<value>)
- security_roles review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-02.e-information-security-roles
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "02.e"
  hipaa:
  - "164.308(a)(2)"
  nist_800_53:
  - "PM-2"
```
