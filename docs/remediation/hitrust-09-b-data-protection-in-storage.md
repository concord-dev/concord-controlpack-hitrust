# Sensitive data is encrypted at rest using approved algorithms

`HITRUST-09.b-data-protection-in-storage` · framework **hitrust** · severity **critical** · Data Protection & Privacy

## What this control checks

HITRUST CSF 09.b requires sensitive data at rest to be encrypted with approved algorithms. Concord verifies a cosigned attestation of the encryption scope, the algorithms used, and the key-management reference.

## Why it matters

Encryption at rest is the single most-cited safeguard and the breach-notification safe harbor under HIPAA.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no encryption_at_rest attestation collected
- attestation kind is <value>, expected "encryption_at_rest"
- encryption_at_rest attestation missing required field: <value>
- encryption_at_rest review is overdue (next_review_due=<value>)
- encryption_at_rest review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-09.b-data-protection-in-storage
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "09.b"
  hipaa:
  - "164.312(a)(2)(iv)"
  nist_800_53:
  - "SC-28"
```
