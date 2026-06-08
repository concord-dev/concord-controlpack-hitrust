package concord.hitrust.hitrust_14_c_business_associate_agreements

import rego.v1
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_14_c_business_associate_agreements")
	msg := "HITRUST-14.c-business-associate-agreements: vendor evidence missing"
}

deny contains msg if {
	some v in input.hitrust_14_c_business_associate_agreements.vendors
	v.tier in {"tier_1", "tier_2"}
	not v.current_cert
	msg := sprintf("HITRUST-14.c-business-associate-agreements: %s has no current cert in scope", [v.name])
}
