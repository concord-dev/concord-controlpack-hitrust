# Mobile devices accessing ePHI are enrolled in MDM with encryption and remote-wipe

`HITRUST-01.n-mobile-device-management` · framework **hitrust** · severity **high** · Access Control

## What this control checks

HITRUST CSF 01.n requires mobile devices handling sensitive data to be centrally managed. Concord verifies a cosigned attestation of MDM enrollment, the device-encryption requirement, and remote-wipe capability.

## Why it matters

Lost or stolen mobile devices are a frequent ePHI breach vector; MDM with encryption and remote-wipe mitigates it.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no mobile_device_management attestation collected
- attestation kind is <value>, expected "mobile_device_management"
- mobile_device_management attestation missing required field: <value>
- mobile_device_management review is overdue (next_review_due=<value>)
- mobile_device_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-01.n-mobile-device-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "01.n"
  hipaa:
  - "164.310(d)(1)"
  nist_800_53:
  - "AC-19"
```
