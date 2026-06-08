package concord.hitrust.hitrust_02_d_security_awareness_training

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_02_d_security_awareness_training")
	msg := "HITRUST-02.d-security-awareness-training: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_02_d_security_awareness_training)
	msg := sprintf("HITRUST-02.d-security-awareness-training: attestation expired (expires_at=%s)", [input.hitrust_02_d_security_awareness_training.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_02_d_security_awareness_training, 365)
	msg := sprintf("HITRUST-02.d-security-awareness-training: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_02_d_security_awareness_training.last_review_at])
}
