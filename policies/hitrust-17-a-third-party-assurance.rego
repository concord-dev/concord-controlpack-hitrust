package concord.hitrust.hitrust_17_a_third_party_assurance

import rego.v1
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_17_a_third_party_assurance")
	msg := "HITRUST-17.a-third-party-assurance: vendor evidence missing"
}

deny contains msg if {
	some v in input.hitrust_17_a_third_party_assurance.vendors
	v.tier in {"tier_1", "tier_2"}
	not v.current_cert
	msg := sprintf("HITRUST-17.a-third-party-assurance: %s has no current cert in scope", [v.name])
}
