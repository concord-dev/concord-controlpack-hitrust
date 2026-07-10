# Media is sanitised prior to disposal or reuse

`HITRUST-07.c-secure-disposal-or-reuse` · framework **hitrust** · severity **high** · Physical & Environmental Security

## What this control checks

HITRUST CSF 07.c requires secure sanitisation of media before disposal or reuse. Concord verifies a cosigned attestation of the sanitisation method (a NIST 800-88 approved technique), the verification process, and scope.

## Why it matters

Improperly disposed media is a classic source of breaches from resold or discarded equipment.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no media_sanitisation attestation collected
- attestation kind is <value>, expected "media_sanitisation"
- media_sanitisation attestation missing required field: <value>
- media_sanitisation review is overdue (next_review_due=<value>)
- media_sanitisation review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-07.c-secure-disposal-or-reuse
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "07.c"
  hipaa:
  - "164.310(d)(2)(i)"
  nist_800_53:
  - "MP-6"
```
