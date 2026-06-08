package concord.hitrust.hitrust_08_b_network_security_management

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_08_b_network_security_management")
	msg := "HITRUST-08.b-network-security-management: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_08_b_network_security_management.resources
	not r.compliant
	msg := sprintf("HITRUST-08.b-network-security-management: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
