package concord.hitrust.hitrust_09_b_data_protection_in_storage

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_09_b_data_protection_in_storage")
	msg := "HITRUST-09.b-data-protection-in-storage: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_09_b_data_protection_in_storage.resources
	not r.compliant
	msg := sprintf("HITRUST-09.b-data-protection-in-storage: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
