package concord.hitrust.hitrust_02_a_acceptable_use

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_02_a_acceptable_use")
	msg := "HITRUST-02.a-acceptable-use: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_02_a_acceptable_use)
	msg := sprintf("HITRUST-02.a-acceptable-use: attestation expired (expires_at=%s)", [input.hitrust_02_a_acceptable_use.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_02_a_acceptable_use, 365)
	msg := sprintf("HITRUST-02.a-acceptable-use: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_02_a_acceptable_use.last_review_at])
}
