package concord.hitrust.c02_d_security_awareness_training

import rego.v1

# HITRUST CSF v11 02.d — Annual security awareness training is delivered and recorded
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"training_program", "completion_tracking", "training_frequency", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no security_awareness_training attestation collected"
}

deny contains msg if {
	input.attestation.kind != "security_awareness_training"
	msg := sprintf("attestation kind is %q, expected \"security_awareness_training\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("security_awareness_training attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("security_awareness_training review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("security_awareness_training review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
