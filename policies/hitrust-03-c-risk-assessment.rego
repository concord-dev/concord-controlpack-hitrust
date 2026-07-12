package concord.hitrust.c03_c_risk_assessment

import rego.v1

# HITRUST CSF v11 03.c — Annual risk assessment is conducted on systems handling sensitive data
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"assessment_scope", "methodology", "findings_tracked", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no risk_assessment attestation collected"
}

deny contains msg if {
	input.attestation.kind != "risk_assessment"
	msg := sprintf("attestation kind is %q, expected \"risk_assessment\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("risk_assessment attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("risk_assessment review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("risk_assessment review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
