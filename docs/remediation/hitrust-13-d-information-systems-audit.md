# Audits of information systems are planned and authorised

`HITRUST-13.d-information-systems-audit` · framework **hitrust** · severity **low** · Compliance & Audit

## What this control checks

HITRUST CSF 13.d requires audits of information systems to be planned and authorised to minimise disruption. Concord verifies a cosigned attestation of the audit-planning process, authorization, and disruption minimisation.

## Why it matters

Uncoordinated audit activity on production can itself cause outages or expose data.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no information_systems_audit attestation collected
- attestation kind is <value>, expected "information_systems_audit"
- information_systems_audit attestation missing required field: <value>
- information_systems_audit review is overdue (next_review_due=<value>)
- information_systems_audit review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-13.d-information-systems-audit
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "13.d"
  hipaa:
  - "164.312(b)"
  nist_800_53:
  - "AU-5"
  - "CA-2"
```
