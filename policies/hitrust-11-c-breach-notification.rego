package concord.hitrust.hitrust_11_c_breach_notification

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_11_c_breach_notification")
	msg := "HITRUST-11.c-breach-notification: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_11_c_breach_notification)
	msg := sprintf("HITRUST-11.c-breach-notification: attestation expired (expires_at=%s)", [input.hitrust_11_c_breach_notification.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_11_c_breach_notification, 365)
	msg := sprintf("HITRUST-11.c-breach-notification: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_11_c_breach_notification.last_review_at])
}
