package concord.hitrust.c07_c_secure_disposal_or_reuse

import rego.v1

# HITRUST CSF v11 07.c — Media is sanitised prior to disposal or reuse
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"sanitisation_method", "verification_process", "scope", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no media_sanitisation attestation collected"
}

deny contains msg if {
	input.attestation.kind != "media_sanitisation"
	msg := sprintf("attestation kind is %q, expected \"media_sanitisation\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("media_sanitisation attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("media_sanitisation review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("media_sanitisation review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
