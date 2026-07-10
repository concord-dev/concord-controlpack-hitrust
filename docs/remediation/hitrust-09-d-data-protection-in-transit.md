# Sensitive data in transit is protected with TLS 1.2+

`HITRUST-09.d-data-protection-in-transit` · framework **hitrust** · severity **critical** · Data Protection & Privacy

## What this control checks

HITRUST CSF 09.d requires sensitive data in transit to be protected with strong transport encryption (TLS 1.2+). Concord verifies a cosigned attestation of the TLS requirement, enforcement scope, and prohibition of weak protocols.

## Why it matters

Cleartext transmission of sensitive data is interceptable end-to-end; enforced TLS closes that gap.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no encryption_in_transit attestation collected
- attestation kind is <value>, expected "encryption_in_transit"
- encryption_in_transit attestation missing required field: <value>
- encryption_in_transit review is overdue (next_review_due=<value>)
- encryption_in_transit review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-09.d-data-protection-in-transit
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "09.d"
  hipaa:
  - "164.312(e)(2)(ii)"
  nist_800_53:
  - "SC-8"
```
