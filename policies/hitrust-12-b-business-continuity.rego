package concord.hitrust.hitrust_12_b_business_continuity

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_12_b_business_continuity")
	msg := "HITRUST-12.b-business-continuity: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_12_b_business_continuity)
	msg := sprintf("HITRUST-12.b-business-continuity: attestation expired (expires_at=%s)", [input.hitrust_12_b_business_continuity.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_12_b_business_continuity, 365)
	msg := sprintf("HITRUST-12.b-business-continuity: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_12_b_business_continuity.last_review_at])
}
