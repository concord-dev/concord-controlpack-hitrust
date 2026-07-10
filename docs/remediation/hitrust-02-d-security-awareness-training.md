# Annual security awareness training is delivered and recorded

`HITRUST-02.d-security-awareness-training` · framework **hitrust** · severity **medium** · Endpoint Protection & Awareness

## What this control checks

HITRUST CSF 02.d requires ongoing security awareness training for the workforce. Concord verifies a cosigned attestation of the training program, completion tracking, and delivery frequency.

## Why it matters

Human error drives most incidents; recurring awareness training is the primary mitigating control.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no security_awareness_training attestation collected
- attestation kind is <value>, expected "security_awareness_training"
- security_awareness_training attestation missing required field: <value>
- security_awareness_training review is overdue (next_review_due=<value>)
- security_awareness_training review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-02.d-security-awareness-training
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "02.d"
  hipaa:
  - "164.308(a)(5)(i)"
  nist_800_53:
  - "AT-2"
```
