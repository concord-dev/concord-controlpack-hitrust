package concord.hitrust.hitrust_13_d_information_systems_audit

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_13_d_information_systems_audit")
	msg := "HITRUST-13.d-information-systems-audit: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_13_d_information_systems_audit)
	msg := sprintf("HITRUST-13.d-information-systems-audit: attestation expired (expires_at=%s)", [input.hitrust_13_d_information_systems_audit.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_13_d_information_systems_audit, 365)
	msg := sprintf("HITRUST-13.d-information-systems-audit: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_13_d_information_systems_audit.last_review_at])
}
