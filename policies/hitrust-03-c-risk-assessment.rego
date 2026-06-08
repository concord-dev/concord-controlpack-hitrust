package concord.hitrust.hitrust_03_c_risk_assessment

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_03_c_risk_assessment")
	msg := "HITRUST-03.c-risk-assessment: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_03_c_risk_assessment)
	msg := sprintf("HITRUST-03.c-risk-assessment: attestation expired (expires_at=%s)", [input.hitrust_03_c_risk_assessment.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_03_c_risk_assessment, 365)
	msg := sprintf("HITRUST-03.c-risk-assessment: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_03_c_risk_assessment.last_review_at])
}
