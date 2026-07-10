# Roles for information security within the organisation are formalised

`HITRUST-05.a-internal-organisation` · framework **hitrust** · severity **low** · Organization of Information Security

## What this control checks

HITRUST CSF 05.a requires an internal organization structure for information security. Concord verifies a cosigned attestation of the governance structure, the security-committee charter, and reporting lines.

## Why it matters

A defined governance structure ensures security decisions have owners and escalation paths.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no internal_organization attestation collected
- attestation kind is <value>, expected "internal_organization"
- internal_organization attestation missing required field: <value>
- internal_organization review is overdue (next_review_due=<value>)
- internal_organization review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-05.a-internal-organisation
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "05.a"
  hipaa:
  - "164.308(a)(2)"
  nist_800_53:
  - "PM-2"
```
