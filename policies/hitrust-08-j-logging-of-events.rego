package concord.hitrust.hitrust_08_j_logging_of_events

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_08_j_logging_of_events")
	msg := "HITRUST-08.j-logging-of-events: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_08_j_logging_of_events.resources
	not r.compliant
	msg := sprintf("HITRUST-08.j-logging-of-events: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
