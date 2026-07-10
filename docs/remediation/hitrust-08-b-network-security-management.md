# Network controls protect ingress and egress at trust boundaries

`HITRUST-08.b-network-security-management` · framework **hitrust** · severity **high** · Network & Operations Management

## What this control checks

HITRUST CSF 08.b requires network controls protecting traffic at trust boundaries. Concord verifies a cosigned attestation of the boundary controls, ingress/egress rules, and monitoring.

## Why it matters

The network boundary is the primary perimeter; weak ingress/egress control invites intrusion and exfiltration.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no network_security_management attestation collected
- attestation kind is <value>, expected "network_security_management"
- network_security_management attestation missing required field: <value>
- network_security_management review is overdue (next_review_due=<value>)
- network_security_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-08.b-network-security-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "08.b"
  hipaa:
  - "164.312(e)(1)"
  nist_800_53:
  - "SC-7"
```
