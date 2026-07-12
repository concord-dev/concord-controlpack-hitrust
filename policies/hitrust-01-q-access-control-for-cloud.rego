package concord.hitrust.c01_q_access_control_for_cloud

import rego.v1

# HITRUST CSF v11 01.q — Cloud account access is controlled and monitored
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"cloud_iam_policy", "monitoring", "review_process", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no cloud_access_control attestation collected"
}

deny contains msg if {
	input.attestation.kind != "cloud_access_control"
	msg := sprintf("attestation kind is %q, expected \"cloud_access_control\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("cloud_access_control attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("cloud_access_control review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("cloud_access_control review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
