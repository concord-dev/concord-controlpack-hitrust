# Acceptable use policy is documented and signed by workforce

`HITRUST-02.a-acceptable-use` · framework **hitrust** · severity **medium** · Endpoint Protection & Awareness

## What this control checks

HITRUST CSF 02.a requires an acceptable-use policy for information assets, acknowledged by the workforce. Concord verifies a cosigned attestation of the acceptable-use rules, acknowledgement tracking, and enforcement.

## Why it matters

A signed AUP is what makes misuse enforceable and sets baseline workforce security expectations.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no acceptable_use attestation collected
- attestation kind is <value>, expected "acceptable_use"
- acceptable_use attestation missing required field: <value>
- acceptable_use review is overdue (next_review_due=<value>)
- acceptable_use review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-02.a-acceptable-use
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "02.a"
  hipaa:
  - "164.310(b)"
  nist_800_53:
  - "PL-4"
```
