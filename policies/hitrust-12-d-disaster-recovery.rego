package concord.hitrust.hitrust_12_d_disaster_recovery

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_12_d_disaster_recovery")
	msg := "HITRUST-12.d-disaster-recovery: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_12_d_disaster_recovery.resources
	not r.compliant
	msg := sprintf("HITRUST-12.d-disaster-recovery: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
