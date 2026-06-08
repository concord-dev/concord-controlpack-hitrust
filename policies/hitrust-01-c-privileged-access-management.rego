package concord.hitrust.hitrust_01_c_privileged_access_management

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_c_privileged_access_management")
	msg := "HITRUST-01.c-privileged-access-management: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_c_privileged_access_management.resources
	not r.compliant
	msg := sprintf("HITRUST-01.c-privileged-access-management: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
