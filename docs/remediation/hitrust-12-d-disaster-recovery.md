# DR controls (backups, replication) meet RPO/RTO targets

`HITRUST-12.d-disaster-recovery` · framework **hitrust** · severity **high** · Business Continuity & DR

## What this control checks

HITRUST CSF 12.d requires disaster-recovery controls meeting RPO/RTO targets. Concord verifies a cosigned attestation of the backup strategy, the RPO/RTO targets, and restore testing.

## Why it matters

Untested backups are a false sense of security; tested DR is what actually meets recovery commitments.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no disaster_recovery attestation collected
- attestation kind is <value>, expected "disaster_recovery"
- disaster_recovery attestation missing required field: <value>
- disaster_recovery review is overdue (next_review_due=<value>)
- disaster_recovery review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-12.d-disaster-recovery
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "12.d"
  hipaa:
  - "164.308(a)(7)(ii)(A)"
  nist_800_53:
  - "CP-9"
  - "CP-10"
```
