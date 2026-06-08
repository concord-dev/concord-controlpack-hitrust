package concord.hitrust.hitrust_03_a_risk_management_program

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_03_a_risk_management_program")
	msg := "HITRUST-03.a-risk-management-program: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_03_a_risk_management_program)
	msg := sprintf("HITRUST-03.a-risk-management-program: attestation expired (expires_at=%s)", [input.hitrust_03_a_risk_management_program.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_03_a_risk_management_program, 365)
	msg := sprintf("HITRUST-03.a-risk-management-program: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_03_a_risk_management_program.last_review_at])
}
