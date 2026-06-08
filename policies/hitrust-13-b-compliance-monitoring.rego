package concord.hitrust.hitrust_13_b_compliance_monitoring

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_13_b_compliance_monitoring")
	msg := "HITRUST-13.b-compliance-monitoring: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_13_b_compliance_monitoring)
	msg := sprintf("HITRUST-13.b-compliance-monitoring: attestation expired (expires_at=%s)", [input.hitrust_13_b_compliance_monitoring.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_13_b_compliance_monitoring, 365)
	msg := sprintf("HITRUST-13.b-compliance-monitoring: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_13_b_compliance_monitoring.last_review_at])
}
