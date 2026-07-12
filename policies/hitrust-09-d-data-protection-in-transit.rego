package concord.hitrust.c09_d_data_protection_in_transit

import rego.v1

# HITRUST CSF v11 09.d — Sensitive data in transit is protected with TLS 1.2+
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"tls_requirement", "enforcement_scope", "weak_protocol_prohibition", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no encryption_in_transit attestation collected"
}

deny contains msg if {
	input.attestation.kind != "encryption_in_transit"
	msg := sprintf("attestation kind is %q, expected \"encryption_in_transit\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("encryption_in_transit attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("encryption_in_transit review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("encryption_in_transit review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
