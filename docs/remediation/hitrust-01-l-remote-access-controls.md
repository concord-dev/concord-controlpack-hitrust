# Remote access is restricted, encrypted, and logged

`HITRUST-01.l-remote-access-controls` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.l requires remote access to be restricted, encrypted, and logged. Concord verifies a cosigned attestation of the remote-access policy, the encryption requirement, and logging coverage.

## Why it matters

Remote access extends the trust boundary off-premises; encryption and logging are what keep it accountable.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no remote_access_controls attestation collected
- attestation kind is <value>, expected "remote_access_controls"
- remote_access_controls attestation missing required field: <value>
- remote_access_controls review is overdue (next_review_due=<value>)
- remote_access_controls review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.l-remote-access-controls
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.l"
  hipaa:
  - "164.312(e)(1)"
  nist_800_53:
  - "AC-17"
```
