package concord.hitrust.hitrust_10_h_change_management

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_10_h_change_management")
	msg := "HITRUST-10.h-change-management: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_10_h_change_management)
	msg := sprintf("HITRUST-10.h-change-management: attestation expired (expires_at=%s)", [input.hitrust_10_h_change_management.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_10_h_change_management, 365)
	msg := sprintf("HITRUST-10.h-change-management: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_10_h_change_management.last_review_at])
}
