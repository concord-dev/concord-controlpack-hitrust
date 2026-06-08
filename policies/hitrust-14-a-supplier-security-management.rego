package concord.hitrust.hitrust_14_a_supplier_security_management

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_14_a_supplier_security_management")
	msg := "HITRUST-14.a-supplier-security-management: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_14_a_supplier_security_management)
	msg := sprintf("HITRUST-14.a-supplier-security-management: attestation expired (expires_at=%s)", [input.hitrust_14_a_supplier_security_management.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_14_a_supplier_security_management, 365)
	msg := sprintf("HITRUST-14.a-supplier-security-management: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_14_a_supplier_security_management.last_review_at])
}
