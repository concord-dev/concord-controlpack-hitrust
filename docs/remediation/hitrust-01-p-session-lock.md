# Sessions are locked after defined idle time

`HITRUST-01.p-session-lock` · framework **hitrust** · severity **medium** · Access Control

## What this control checks

HITRUST CSF 01.p requires sessions to lock after a defined period of inactivity. Concord verifies a cosigned attestation of the idle-timeout threshold, the lock mechanism, and its scope.

## Why it matters

Unattended, unlocked sessions expose sensitive data to anyone with physical access.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no session_lock attestation collected
- attestation kind is <value>, expected "session_lock"
- session_lock attestation missing required field: <value>
- session_lock review is overdue (next_review_due=<value>)
- session_lock review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.p-session-lock
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.p"
  hipaa:
  - "164.312(a)(2)(iii)"
  nist_800_53:
  - "AC-11"
```
