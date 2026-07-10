# Compliance with policies, regulations, and contracts is monitored

`HITRUST-13.b-compliance-monitoring` · framework **hitrust** · severity **medium** · Compliance & Audit

## What this control checks

HITRUST CSF 13.b requires monitoring of compliance with policies, regulations, and contracts. Concord verifies a cosigned attestation of the monitoring scope, review cadence, and how exceptions are tracked.

## Why it matters

Compliance drifts silently; active monitoring catches gaps before an auditor or regulator does.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no compliance_monitoring attestation collected
- attestation kind is <value>, expected "compliance_monitoring"
- compliance_monitoring attestation missing required field: <value>
- compliance_monitoring review is overdue (next_review_due=<value>)
- compliance_monitoring review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-13.b-compliance-monitoring
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "13.b"
  hipaa:
  - "164.308(a)(8)"
  nist_800_53:
  - "CA-2"
  - "PM-14"
```
