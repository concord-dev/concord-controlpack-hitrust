package concord.hitrust.hitrust_06_a_asset_management

import rego.v1
import data.concord.lib.collection
import data.concord.lib.evidence

deny contains msg if {
	not evidence.present(input, "hitrust_06_a_asset_management")
	msg := "HITRUST-06.a-asset-management: aws evidence missing"
}

deny contains msg if {
	some r in input.hitrust_06_a_asset_management.resources
	not r.compliant
	msg := sprintf("HITRUST-06.a-asset-management: resource %q is non-compliant (reason: %s)", [r.arn, r.reason])
}
