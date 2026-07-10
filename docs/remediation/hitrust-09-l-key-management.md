# Cryptographic keys are protected against unauthorised access and modification

`HITRUST-09.l-key-management` · framework **hitrust** · severity **high** · Data Protection & Privacy

## What this control checks

HITRUST CSF 09.l requires cryptographic keys to be protected across their lifecycle. Concord verifies a cosigned attestation of the key lifecycle (generation, storage, rotation, destruction), access controls, and rotation policy.

## Why it matters

Encryption is only as strong as its key management; compromised keys nullify every encryption control.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no key_management attestation collected
- attestation kind is <value>, expected "key_management"
- key_management attestation missing required field: <value>
- key_management review is overdue (next_review_due=<value>)
- key_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-09.l-key-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "09.l"
  hipaa:
  - "164.312(a)(2)(iv)"
  nist_800_53:
  - "SC-12"
```
