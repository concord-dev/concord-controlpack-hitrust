# Strong password policy is enforced for every system component

`HITRUST-01.e-password-management` · framework **hitrust** · severity **medium** · Access Control

## What this control checks

HITRUST CSF 01.e requires a strong password policy enforced across system components. Concord verifies a cosigned attestation of the password policy, the complexity/rotation requirements, and enforcement scope.

## Why it matters

Weak or reused passwords remain a leading breach cause; enforced complexity is the baseline authenticator control.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no password_management attestation collected
- attestation kind is <value>, expected "password_management"
- password_management attestation missing required field: <value>
- password_management review is overdue (next_review_due=<value>)
- password_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.e-password-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.e"
  hipaa:
  - "164.308(a)(5)(ii)(D)"
  nist_800_53:
  - "IA-5"
```
