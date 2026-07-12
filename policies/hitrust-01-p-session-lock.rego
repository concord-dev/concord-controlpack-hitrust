package concord.hitrust.c01_p_session_lock

import rego.v1

# HITRUST CSF v11 01.p — Sessions are locked after defined idle time
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"idle_timeout", "lock_mechanism", "scope", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no session_lock attestation collected"
}

deny contains msg if {
	input.attestation.kind != "session_lock"
	msg := sprintf("attestation kind is %q, expected \"session_lock\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("session_lock attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("session_lock review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("session_lock review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
