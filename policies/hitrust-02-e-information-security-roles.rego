package concord.hitrust.hitrust_02_e_information_security_roles

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_02_e_information_security_roles")
	msg := "HITRUST-02.e-information-security-roles: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_02_e_information_security_roles)
	msg := sprintf("HITRUST-02.e-information-security-roles: attestation expired (expires_at=%s)", [input.hitrust_02_e_information_security_roles.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_02_e_information_security_roles, 365)
	msg := sprintf("HITRUST-02.e-information-security-roles: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_02_e_information_security_roles.last_review_at])
}
