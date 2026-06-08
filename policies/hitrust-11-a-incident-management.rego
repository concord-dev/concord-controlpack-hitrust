package concord.hitrust.hitrust_11_a_incident_management

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_11_a_incident_management")
	msg := "HITRUST-11.a-incident-management: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_11_a_incident_management)
	msg := sprintf("HITRUST-11.a-incident-management: attestation expired (expires_at=%s)", [input.hitrust_11_a_incident_management.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_11_a_incident_management, 365)
	msg := sprintf("HITRUST-11.a-incident-management: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_11_a_incident_management.last_review_at])
}
