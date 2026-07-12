package concord.hitrust.c08_j_logging_of_events

import rego.v1

# HITRUST CSF v11 08.j — Audit logs capture user, admin, and security events
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"logged_event_types", "retention_period", "log_protection", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no event_logging attestation collected"
}

deny contains msg if {
	input.attestation.kind != "event_logging"
	msg := sprintf("attestation kind is %q, expected \"event_logging\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("event_logging attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("event_logging review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("event_logging review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
