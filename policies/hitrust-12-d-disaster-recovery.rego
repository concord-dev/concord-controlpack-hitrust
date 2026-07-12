package concord.hitrust.c12_d_disaster_recovery

import rego.v1

# HITRUST CSF v11 12.d — DR controls (backups, replication) meet RPO/RTO targets
# Structured attestation (source: attestation / policy_attestation).

required_fields := {"backup_strategy", "rpo_rto_targets", "restore_testing", "last_reviewed_at", "next_review_due"}

deny contains msg if {
	not input.attestation
	msg := "no disaster_recovery attestation collected"
}

deny contains msg if {
	input.attestation.kind != "disaster_recovery"
	msg := sprintf("attestation kind is %q, expected \"disaster_recovery\"", [input.attestation.kind])
}

deny contains msg if {
	some f in required_fields
	not input.attestation.attested_fields[f]
	msg := sprintf("disaster_recovery attestation missing required field: %s", [f])
}

deny contains msg if {
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < time.now_ns()
	msg := sprintf("disaster_recovery review is overdue (next_review_due=%s)", [input.attestation.attested_fields.next_review_due])
}

warn contains msg if {
	now_ns := time.now_ns()
	review_due := time.parse_rfc3339_ns(input.attestation.attested_fields.next_review_due)
	review_due < (now_ns + 30 * 24 * 3600 * 1000 * 1000 * 1000)
	review_due >= now_ns
	msg := sprintf("disaster_recovery review due within 30 days (%s)", [input.attestation.attested_fields.next_review_due])
}
