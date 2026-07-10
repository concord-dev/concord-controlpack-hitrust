# Information security policy framework exists and is reviewed annually

`HITRUST-04.a-policy-framework` · framework **hitrust** · severity **medium** · Information Security Policy

## What this control checks

HITRUST CSF 04.a requires a documented, approved, and reviewed information security policy framework. Concord verifies a cosigned attestation of the policy inventory, the approving authority, and the review cadence.

## Why it matters

The policy framework is the top of the control hierarchy; stale or absent policy undermines everything below it.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no policy_framework attestation collected
- attestation kind is <value>, expected "policy_framework"
- policy_framework attestation missing required field: <value>
- policy_framework review is overdue (next_review_due=<value>)
- policy_framework review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-04.a-policy-framework
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "04.a"
  hipaa:
  - "164.316(a)"
  nist_800_53:
  - "PM-1"
  - "PL-1"
```
