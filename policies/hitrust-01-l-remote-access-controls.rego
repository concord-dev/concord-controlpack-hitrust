package concord.hitrust.c01_l_remote_access_controls

import rego.v1

# HITRUST CSF v11 01.l — Remote access is restricted, encrypted, and logged
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"remote_access_policy", "encryption_requirement", "logging_coverage", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no remote_access_controls attestation collected"
}

deny contains msg if {
	input.attestation.kind != "remote_access_controls"
	msg := sprintf("attestation kind is %q, expected \"remote_access_controls\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("remote_access_controls attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("remote_access_controls review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("remote_access_controls review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
