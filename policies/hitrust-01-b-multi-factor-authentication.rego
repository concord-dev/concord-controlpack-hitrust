package concord.hitrust.hitrust_01_b_multi_factor_authentication

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_01_b_multi_factor_authentication")
	msg := "HITRUST-01.b-multi-factor-authentication: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_01_b_multi_factor_authentication.resources
	not r.compliant
	msg := sprintf("HITRUST-01.b-multi-factor-authentication: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
