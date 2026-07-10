# Risk management program is documented and reviewed annually

`HITRUST-03.a-risk-management-program` · framework **hitrust** · severity **high** · Risk Management

## What this control checks

HITRUST CSF 03.a requires a documented, governed risk-management program. Concord verifies a cosigned attestation of the program scope, its governance, and the risk methodology, reviewed at least annually.

## Why it matters

Risk management is the engine that prioritizes every other control; HITRUST anchors the framework to it.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no risk_management_program attestation collected
- attestation kind is <value>, expected "risk_management_program"
- risk_management_program attestation missing required field: <value>
- risk_management_program review is overdue (next_review_due=<value>)
- risk_management_program review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-03.a-risk-management-program
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "03.a"
  hipaa:
  - "164.308(a)(1)(ii)(B)"
  nist_800_53:
  - "PM-9"
  - "RA-3"
```
