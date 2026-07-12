package concord.hitrust.c01_e_password_management

import rego.v1

# HITRUST CSF v11 01.e — Strong password policy is enforced for every system component
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"password_policy", "complexity_requirements", "enforcement_scope", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no password_management attestation collected"
}

deny contains msg if {
	input.attestation.kind != "password_management"
	msg := sprintf("attestation kind is %q, expected \"password_management\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("password_management attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("password_management review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("password_management review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
