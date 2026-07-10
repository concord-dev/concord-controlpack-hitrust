# Privacy program covers PHI handling end-to-end

`HITRUST-16.a-privacy-program` · framework **hitrust** · severity **high** · Privacy Practices

## What this control checks

HITRUST CSF 16.a requires a privacy program covering PHI handling end to end. Concord verifies a cosigned attestation of the program scope, the PHI-handling controls, and the data-subject-rights process.

## Why it matters

Privacy program gaps drive both regulatory penalties and the breaches they are meant to prevent.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no privacy_program attestation collected
- attestation kind is <value>, expected "privacy_program"
- privacy_program attestation missing required field: <value>
- privacy_program review is overdue (next_review_due=<value>)
- privacy_program review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-16.a-privacy-program
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "16.a"
  hipaa:
  - "164.520"
  nist_800_53:
  - "PT-1"
```
