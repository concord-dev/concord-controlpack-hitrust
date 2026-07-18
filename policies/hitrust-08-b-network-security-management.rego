package concord.hitrust.c08_b_network_security_management

import rego.v1

# HITRUST CSF v11 08.b — Network security management at trust boundaries. Concord verifies this technically over the
# security-group inventory (input.security_groups.groups[]): no group may expose
# a sensitive administrative or database service port to the entire internet
# (0.0.0.0/0). Fail-closed: no evidence is a denial.

sensitive_ports := {22, 3389, 3306, 5432, 6379, 9200, 27017}

deny contains msg if {
	not input.security_groups
	msg := "no security-group evidence collected — network exposure cannot be shown as controlled (HITRUST 08.b)"
}

deny contains msg if {
	some sg in input.security_groups.groups
	some rule in sg.ingress_rules
	rule.cidr == "0.0.0.0/0"
	some port in sensitive_ports
	port_in_range(port, rule)
	msg := sprintf("security group %q exposes sensitive service port %d to 0.0.0.0/0 (HITRUST 08.b)", [sg.id, port])
}

port_in_range(port, rule) if {
	rule.from_port <= port
	rule.to_port >= port
}
