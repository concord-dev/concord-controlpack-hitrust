package concord.hitrust.c01_b_multi_factor_authentication

import rego.v1

# HITRUST CSF v11 01.b — Multi-factor authentication is enforced for all privileged and remote access
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"mfa_scope", "enforcement_mechanism", "privileged_coverage", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no mfa_enforcement attestation collected"
}

deny contains msg if {
	input.attestation.kind != "mfa_enforcement"
	msg := sprintf("attestation kind is %q, expected \"mfa_enforcement\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("mfa_enforcement attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("mfa_enforcement review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("mfa_enforcement review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
