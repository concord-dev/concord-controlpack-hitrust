package concord.hitrust.c08_f_monitoring_system_use

import rego.v1

# HITRUST CSF v11 08.f — Monitoring detects unauthorised information processing activities
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"monitoring_coverage", "alerting", "review_process", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no system_monitoring attestation collected"
}

deny contains msg if {
	input.attestation.kind != "system_monitoring"
	msg := sprintf("attestation kind is %q, expected \"system_monitoring\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("system_monitoring attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("system_monitoring review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("system_monitoring review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
