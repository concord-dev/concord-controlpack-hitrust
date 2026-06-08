package concord.hitrust.hitrust_09_l_key_management

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_09_l_key_management")
	msg := "HITRUST-09.l-key-management: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_09_l_key_management.resources
	not r.compliant
	msg := sprintf("HITRUST-09.l-key-management: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
