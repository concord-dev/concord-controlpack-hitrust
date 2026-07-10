# Multi-factor authentication is enforced for all privileged and remote access

`HITRUST-01.b-multi-factor-authentication` · framework **hitrust** · severity **critical** · Access Control

## What this control checks

HITRUST CSF 01.b requires multi-factor authentication for privileged and remote access to systems handling sensitive data. Concord verifies a cosigned attestation of the MFA scope, the enforcement mechanism, and coverage of privileged accounts.

## Why it matters

Single-factor privileged/remote access is the most exploited initial-access path; MFA is HITRUST's headline access control.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no mfa_enforcement attestation collected
- attestation kind is <value>, expected "mfa_enforcement"
- mfa_enforcement attestation missing required field: <value>
- mfa_enforcement review is overdue (next_review_due=<value>)
- mfa_enforcement review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.b-multi-factor-authentication
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.b"
  hipaa:
  - "164.312(d)"
  nist_800_53:
  - "IA-2"
```
