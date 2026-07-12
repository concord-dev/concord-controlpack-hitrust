package concord.hitrust.c12_b_business_continuity

import rego.v1

# HITRUST CSF v11 12.b — Business continuity plan is documented, exercised, and reviewed
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"continuity_plan", "exercise_results", "review_cadence", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no business_continuity attestation collected"
}

deny contains msg if {
	input.attestation.kind != "business_continuity"
	msg := sprintf("attestation kind is %q, expected \"business_continuity\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("business_continuity attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("business_continuity review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("business_continuity review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
