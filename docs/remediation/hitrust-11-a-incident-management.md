# Incident management process is documented and exercised

`HITRUST-11.a-incident-management` · framework **hitrust** · severity **high** · Incident Management

## What this control checks

HITRUST CSF 11.a requires a documented, exercised incident-management process. Concord verifies a cosigned attestation of the response procedures, responder roles, and the exercise cadence.

## Why it matters

An unrehearsed incident response is slow and error-prone; exercises are what make it work under pressure.

## Evidence

Collected from the `attestation` source (`policy_attestation` evidence type).

## What a failure looks like

This control reports a finding when any of the following hold:

- no incident_management attestation collected
- attestation kind is <value>, expected "incident_management"
- incident_management attestation missing required field: <value>
- incident_management review is overdue (next_review_due=<value>)
- incident_management review due within 30 days (<value>)

## Remediation

Bring each affected resource or attestation listed under *What a failure looks like* into compliance, then re-collect evidence. Estimated effort: **2d**. Automated fix available: **false**.

## How to re-verify

```
concord check --controls <pack>/controls --framework hitrust --control-id HITRUST-11.a-incident-management
```

A passing run reports this control green; in CI, `concord gate` exits non-zero while it fails.

## Cross-framework mappings

```
  hitrust:
  - "11.a"
  hipaa:
  - "164.308(a)(6)(i)"
  nist_800_53:
  - "IR-1"
  - "IR-4"
```
