package concord.hitrust.hitrust_04_a_policy_framework

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_04_a_policy_framework")
	msg := "HITRUST-04.a-policy-framework: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_04_a_policy_framework)
	msg := sprintf("HITRUST-04.a-policy-framework: attestation expired (expires_at=%s)", [input.hitrust_04_a_policy_framework.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_04_a_policy_framework, 365)
	msg := sprintf("HITRUST-04.a-policy-framework: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_04_a_policy_framework.last_review_at])
}
