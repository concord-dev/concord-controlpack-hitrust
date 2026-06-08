package concord.hitrust.hitrust_06_c_classification_of_information

import rego.v1
import data.concord.lib.attestation
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_06_c_classification_of_information")
	msg := "HITRUST-06.c-classification-of-information: no signed attestation submitted"
}

deny contains msg if {
	not attestation.not_expired(input.hitrust_06_c_classification_of_information)
	msg := sprintf("HITRUST-06.c-classification-of-information: attestation expired (expires_at=%s)", [input.hitrust_06_c_classification_of_information.expires_at])
}

deny contains msg if {
	not attestation.fresh(input.hitrust_06_c_classification_of_information, 365)
	msg := sprintf("HITRUST-06.c-classification-of-information: attestation not reviewed in 365 days (last_review_at=%s)", [input.hitrust_06_c_classification_of_information.last_review_at])
}
