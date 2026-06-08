package concord.hitrust.hitrust_01_e_password_management

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_e_password_management")
	msg := "HITRUST-01.e-password-management: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_e_password_management.resources
	not r.compliant
	msg := sprintf("HITRUST-01.e-password-management: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
