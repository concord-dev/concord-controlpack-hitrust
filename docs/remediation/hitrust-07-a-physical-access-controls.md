# Physical access to facilities holding sensitive data is restricted

`HITRUST-07.a-physical-access-controls` · framework **hitrust** · severity **medium** · Physical & Environmental Security

## What this control checks

HITRUST CSF 07.a requires physical access to facilities holding sensitive data to be restricted and logged. Concord verifies a cosigned attestation of the physical access-control measures, authorized roles, and access logging.

## Why it matters

Physical access can bypass every logical control; restriction and logging are the compensating safeguards.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no physical_access_controls attestation collected
- attestation kind is <value>, expected "physical_access_controls"
- physical_access_controls attestation missing required field: <value>
- physical_access_controls review is overdue (next_review_due=<value>)
- physical_access_controls review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-07.a-physical-access-controls
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "07.a"
  hipaa:
  - "164.310(a)(1)"
  nist_800_53:
  - "PE-3"
```
