package concord.hitrust.hitrust_01_l_remote_access_controls

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_l_remote_access_controls")
	msg := "HITRUST-01.l-remote-access-controls: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_l_remote_access_controls.resources
	not r.compliant
	msg := sprintf("HITRUST-01.l-remote-access-controls: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
