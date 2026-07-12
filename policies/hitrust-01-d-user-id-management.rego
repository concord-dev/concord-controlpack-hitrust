package concord.hitrust.c01_d_user_id_management

import rego.v1

# HITRUST CSF v11 01.d — Unique user IDs are issued and managed throughout their lifecycle
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"unique_id_policy", "lifecycle_process", "shared_account_prohibition", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no user_id_management attestation collected"
}

deny contains msg if {
	input.attestation.kind != "user_id_management"
	msg := sprintf("attestation kind is %q, expected \"user_id_management\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("user_id_management attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("user_id_management review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("user_id_management review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
