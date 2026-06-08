package concord.hitrust.hitrust_01_n_mobile_device_management

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_n_mobile_device_management")
	msg := "HITRUST-01.n-mobile-device-management: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_01_n_mobile_device_management)
	msg := sprintf("HITRUST-01.n-mobile-device-management: attestation expired (expires_at=%s)", [input.hitrust_01_n_mobile_device_management.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_01_n_mobile_device_management, 365)
	msg := sprintf("HITRUST-01.n-mobile-device-management: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_01_n_mobile_device_management.last_review_at])
}
