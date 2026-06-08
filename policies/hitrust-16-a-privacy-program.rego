package concord.hitrust.hitrust_16_a_privacy_program

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_16_a_privacy_program")
	msg := "HITRUST-16.a-privacy-program: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_16_a_privacy_program)
	msg := sprintf("HITRUST-16.a-privacy-program: attestation expired (expires_at=%s)", [input.hitrust_16_a_privacy_program.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_16_a_privacy_program, 365)
	msg := sprintf("HITRUST-16.a-privacy-program: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_16_a_privacy_program.last_review_at])
}
