package concord.hitrust.hitrust_07_a_physical_access_controls

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_07_a_physical_access_controls")
	msg := "HITRUST-07.a-physical-access-controls: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_07_a_physical_access_controls)
	msg := sprintf("HITRUST-07.a-physical-access-controls: attestation expired (expires_at=%s)", [input.hitrust_07_a_physical_access_controls.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_07_a_physical_access_controls, 365)
	msg := sprintf("HITRUST-07.a-physical-access-controls: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_07_a_physical_access_controls.last_review_at])
}
