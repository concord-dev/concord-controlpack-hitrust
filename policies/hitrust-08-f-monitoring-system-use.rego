package concord.hitrust.hitrust_08_f_monitoring_system_use

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_08_f_monitoring_system_use")
	msg := "HITRUST-08.f-monitoring-system-use: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_08_f_monitoring_system_use.resources
	not r.compliant
	msg := sprintf("HITRUST-08.f-monitoring-system-use: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
