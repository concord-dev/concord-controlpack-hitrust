package concord.hitrust.c13_b_compliance_monitoring

import rego.v1

# HITRUST CSF v11 13.b — Compliance with policies, regulations, and contracts is monitored
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"monitoring_scope", "review_cadence", "exceptions_tracked", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no compliance_monitoring attestation collected"
}

deny contains msg if {
	input.attestation.kind != "compliance_monitoring"
	msg := sprintf("attestation kind is %q, expected \"compliance_monitoring\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("compliance_monitoring attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("compliance_monitoring review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("compliance_monitoring review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
