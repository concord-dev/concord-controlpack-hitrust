package concord.hitrust.hitrust_01_q_access_control_for_cloud

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_q_access_control_for_cloud")
	msg := "HITRUST-01.q-access-control-for-cloud: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_q_access_control_for_cloud.resources
	not r.compliant
	msg := sprintf("HITRUST-01.q-access-control-for-cloud: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
