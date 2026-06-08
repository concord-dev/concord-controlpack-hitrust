package concord.hitrust.hitrust_01_p_session_lock

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_p_session_lock")
	msg := "HITRUST-01.p-session-lock: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_01_p_session_lock)
	msg := sprintf("HITRUST-01.p-session-lock: attestation expired (expires_at=%s)", [input.hitrust_01_p_session_lock.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_01_p_session_lock, 365)
	msg := sprintf("HITRUST-01.p-session-lock: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_01_p_session_lock.last_review_at])
}
