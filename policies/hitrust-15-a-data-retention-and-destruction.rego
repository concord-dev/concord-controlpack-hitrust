package concord.hitrust.hitrust_15_a_data_retention_and_destruction

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_15_a_data_retention_and_destruction")
	msg := "HITRUST-15.a-data-retention-and-destruction: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_15_a_data_retention_and_destruction)
	msg := sprintf("HITRUST-15.a-data-retention-and-destruction: attestation expired (expires_at=%s)", [input.hitrust_15_a_data_retention_and_destruction.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_15_a_data_retention_and_destruction, 365)
	msg := sprintf("HITRUST-15.a-data-retention-and-destruction: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_15_a_data_retention_and_destruction.last_review_at])
}
