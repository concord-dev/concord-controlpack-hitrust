package concord.hitrust.c01_n_mobile_device_management

import rego.v1

# HITRUST CSF v11 01.n — Mobile devices accessing ePHI are enrolled in MDM with encryption and remote-wipe
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"mdm_enrollment", "encryption_requirement", "remote_wipe_capability", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no mobile_device_management attestation collected"
}

deny contains msg if {
	input.attestation.kind != "mobile_device_management"
	msg := sprintf("attestation kind is %q, expected \"mobile_device_management\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("mobile_device_management attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("mobile_device_management review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("mobile_device_management review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
