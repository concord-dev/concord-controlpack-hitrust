# Breach notification process meets HIPAA and state-law timing

`HITRUST-11.c-breach-notification` · framework **hitrust** · severity **high** · Incident Management

## What this control checks

HITRUST CSF 11.c requires a breach-notification process meeting HIPAA and state-law timing. Concord verifies a cosigned attestation of the notification process, the timing requirements, and the authorities/individuals notified.

## Why it matters

Late or missed breach notification is itself a regulatory violation with steep penalties.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no breach_notification attestation collected
- attestation kind is <value>, expected "breach_notification"
- breach_notification attestation missing required field: <value>
- breach_notification review is overdue (next_review_due=<value>)
- breach_notification review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-11.c-breach-notification
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "11.c"
  hipaa:
  - "164.404"
  nist_800_53:
  - "IR-6"
```
