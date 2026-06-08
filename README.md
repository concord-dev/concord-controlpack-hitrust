# concord-controlpack-hitrust

HITRUST Common Security Framework v11 control pack for Concord. 40
controls across the 17 HITRUST control categories (Access Control →
Third-Party Assurance), drawn from the HITRUST CSF v11 published
spec.

## Install

```sh
concord add hitrust
```

(Resolves via `concord-framework-hitrust` which pins this pack.)

## Coverage

HITRUST CSF v11 maps multiple controls to HIPAA, ISO 27001, NIST 800-53,
and PCI DSS. v0.1.0 ships the headline controls per category; v0.2.0+
will expand to the full HITRUST authoritative source.

Every control validates with `concord control validate` (pass + fail
fixtures match the rego).
