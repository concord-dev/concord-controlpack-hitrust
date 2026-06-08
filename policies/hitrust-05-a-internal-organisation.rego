package concord.hitrust.hitrust_05_a_internal_organisation

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_05_a_internal_organisation")
	msg := "HITRUST-05.a-internal-organisation: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_05_a_internal_organisation)
	msg := sprintf("HITRUST-05.a-internal-organisation: attestation expired (expires_at=%s)", [input.hitrust_05_a_internal_organisation.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_05_a_internal_organisation, 365)
	msg := sprintf("HITRUST-05.a-internal-organisation: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_05_a_internal_organisation.last_review_at])
}
