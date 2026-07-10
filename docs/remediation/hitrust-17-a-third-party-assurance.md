# Third-party vendors provide SOC 2 / ISO 27001 / HITRUST evidence

`HITRUST-17.a-third-party-assurance` · framework **hitrust** · severity **medium** · Third-Party Assurance

## What this control checks

HITRUST CSF 17.a requires obtaining assurance evidence (SOC 2, ISO 27001, HITRUST) from third-party vendors. Concord verifies a cosigned attestation of the assurance requirements, the evidence collected per vendor, and the review cadence.

## Why it matters

Independent third-party assurance is how you verify a vendor's controls without auditing them yourself.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no third_party_assurance attestation collected
- attestation kind is <value>, expected "third_party_assurance"
- third_party_assurance attestation missing required field: <value>
- third_party_assurance review is overdue (next_review_due=<value>)
- third_party_assurance review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-17.a-third-party-assurance
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "17.a"
  hipaa:
  - "164.308(b)(1)"
  nist_800_53:
  - "SA-9"
  - "CA-2"
```
