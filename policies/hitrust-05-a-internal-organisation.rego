package concord.hitrust.c05_a_internal_organisation

import rego.v1

# HITRUST CSF v11 05.a — Roles for information security within the organisation are formalised
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"governance_structure", "committee_charter", "reporting_lines", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no internal_organization attestation collected"
}

deny contains msg if {
	input.attestation.kind != "internal_organization"
	msg := sprintf("attestation kind is %q, expected \"internal_organization\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("internal_organization attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("internal_organization review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("internal_organization review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
