package concord.hitrust.c16_a_privacy_program

import rego.v1

# HITRUST CSF v11 16.a — Privacy program covers PHI handling end-to-end
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"program_scope", "phi_handling_controls", "data_subject_rights", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no privacy_program attestation collected"
}

deny contains msg if {
	input.attestation.kind != "privacy_program"
	msg := sprintf("attestation kind is %q, expected \"privacy_program\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("privacy_program attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("privacy_program review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("privacy_program review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
