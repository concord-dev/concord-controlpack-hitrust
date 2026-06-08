package concord.hitrust.hitrust_01_j_network_access_restrictions

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_j_network_access_restrictions")
	msg := "HITRUST-01.j-network-access-restrictions: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_j_network_access_restrictions.resources
	not r.compliant
	msg := sprintf("HITRUST-01.j-network-access-restrictions: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
