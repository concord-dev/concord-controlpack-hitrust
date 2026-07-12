package concord.hitrust.c03_a_risk_management_program

import rego.v1

# HITRUST CSF v11 03.a — Risk management program is documented and reviewed annually
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"program_scope", "governance", "methodology", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no risk_management_program attestation collected"
}

deny contains msg if {
	input.attestation.kind != "risk_management_program"
	msg := sprintf("attestation kind is %q, expected \"risk_management_program\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("risk_management_program attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("risk_management_program review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("risk_management_program review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
