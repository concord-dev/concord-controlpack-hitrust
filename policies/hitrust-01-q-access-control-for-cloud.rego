package concord.hitrust.c01_q_access_control_for_cloud

import rego.v1

# HITRUST CSF v11 01.q — Access control for cloud services. Concord verifies this technically over the
# IAM policy inventory (input.iam_policies.identities[].attached_policies[]): no
# identity may hold a standing full-admin grant — neither the AWS-managed
# AdministratorAccess policy nor an Allow of Action "*" on Resource "*".
# Fail-closed: no evidence is a denial.

deny contains msg if {
	not input.iam_policies
	msg := "no IAM policy evidence collected — least-privilege access cannot be demonstrated (HITRUST 01.q)"
}

deny contains msg if {
	some id in input.iam_policies.identities
	some p in id.attached_policies
	p.policy_name == "AdministratorAccess"
	msg := sprintf("IAM %s %q is attached to AdministratorAccess — cloud access is not least-privilege (HITRUST 01.q)", [identity_type(id), id.name])
}

deny contains msg if {
	some id in input.iam_policies.identities
	some p in id.attached_policies
	some stmt in p.document.Statement
	stmt.Effect == "Allow"
	action_is_wildcard(stmt)
	resource_is_wildcard(stmt)
	msg := sprintf("IAM %s %q attaches policy %q allowing Action \"*\" on Resource \"*\" — broader than cloud access control permits (HITRUST 01.q)", [identity_type(id), id.name, p.policy_name])
}

identity_type(id) := id.type

identity_type(id) := "identity" if not id.type

action_is_wildcard(stmt) if stmt.Action == "*"

action_is_wildcard(stmt) if {
	some a in stmt.Action
	a == "*"
}

resource_is_wildcard(stmt) if stmt.Resource == "*"

resource_is_wildcard(stmt) if {
	some r in stmt.Resource
	r == "*"
}
