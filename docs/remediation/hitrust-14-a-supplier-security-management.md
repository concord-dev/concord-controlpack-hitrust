# Suppliers handling sensitive data are evaluated and monitored

`HITRUST-14.a-supplier-security-management` · framework **hitrust** · severity **high** · Third-Party Security

## What this control checks

HITRUST CSF 14.a requires suppliers handling sensitive data to be evaluated and monitored. Concord verifies a cosigned attestation of the evaluation process, the security requirements imposed, and ongoing monitoring.

## Why it matters

Third parties are a leading breach vector; supplier evaluation and monitoring govern that inherited risk.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no supplier_security_management attestation collected
- attestation kind is <value>, expected "supplier_security_management"
- supplier_security_management attestation missing required field: <value>
- supplier_security_management review is overdue (next_review_due=<value>)
- supplier_security_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-14.a-supplier-security-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "14.a"
  hipaa:
  - "164.308(b)(1)"
  nist_800_53:
  - "SR-3"
  - "SA-9"
```
