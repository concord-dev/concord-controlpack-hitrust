# Audit logs capture user, admin, and security events

`HITRUST-08.j-logging-of-events` · framework **hitrust** · severity **high** · Network & Operations Management

## What this control checks

HITRUST CSF 08.j requires audit logs capturing user, administrator, and security events. Concord verifies a cosigned attestation of the logged event types, the retention period, and log protection.

## Why it matters

Without comprehensive, protected logs there is no forensic trail and no way to prove or investigate misuse.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no event_logging attestation collected
- attestation kind is <value>, expected "event_logging"
- event_logging attestation missing required field: <value>
- event_logging review is overdue (next_review_due=<value>)
- event_logging review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-08.j-logging-of-events
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "08.j"
  hipaa:
  - "164.312(b)"
  nist_800_53:
  - "AU-2"
  - "AU-12"
```
