package concord.hitrust.hitrust_07_c_secure_disposal_or_reuse

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_07_c_secure_disposal_or_reuse")
	msg := "HITRUST-07.c-secure-disposal-or-reuse: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_07_c_secure_disposal_or_reuse)
	msg := sprintf("HITRUST-07.c-secure-disposal-or-reuse: attestation expired (expires_at=%s)", [input.hitrust_07_c_secure_disposal_or_reuse.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_07_c_secure_disposal_or_reuse, 365)
	msg := sprintf("HITRUST-07.c-secure-disposal-or-reuse: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_07_c_secure_disposal_or_reuse.last_review_at])
}
