package concord.hitrust.c01_j_network_access_restrictions

import rego.v1

# HITRUST CSF v11 01.j — Network access is restricted based on need-to-know and least privilege
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"segmentation_policy", "access_rules", "review_process", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no network_access_restriction attestation collected"
}

deny contains msg if {
	input.attestation.kind != "network_access_restriction"
	msg := sprintf("attestation kind is %q, expected \"network_access_restriction\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("network_access_restriction attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("network_access_restriction review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("network_access_restriction review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
