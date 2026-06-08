package concord.hitrust.hitrust_09_d_data_protection_in_transit

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_09_d_data_protection_in_transit")
	msg := "HITRUST-09.d-data-protection-in-transit: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_09_d_data_protection_in_transit.resources
	not r.compliant
	msg := sprintf("HITRUST-09.d-data-protection-in-transit: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
