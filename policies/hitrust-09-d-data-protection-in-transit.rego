package concord.hitrust.c09_d_data_protection_in_transit

import rego.v1

# HITRUST CSF v11 09.d — Data protection in transit. Data transmitted over
# networks must be protected by strong transport encryption. Concord verifies
# this technically over the load-balancer inventory
# (input.tls_endpoints.load_balancers[]): no listener may transmit over a
# plaintext protocol (HTTP/TCP), and every encrypted listener must negotiate
# TLS 1.2 or higher. Fail-closed: no evidence is a denial.

tls12plus_policies := {
	"ELBSecurityPolicy-TLS13-1-2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
	"ELBSecurityPolicy-TLS-1-2-2017-01",
	"ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
	"ELBSecurityPolicy-FS-1-2-2019-08",
	"ELBSecurityPolicy-FS-1-2-Res-2019-08",
	"ELBSecurityPolicy-FS-1-2-Res-2020-10",
}

deny contains msg if {
	not input.tls_endpoints
	msg := "no TLS-endpoint evidence collected — data-in-transit protection cannot be demonstrated (HITRUST 09.d)"
}

deny contains msg if {
	some lb in input.tls_endpoints.load_balancers
	some l in lb.listeners
	plaintext_protocol(l)
	msg := sprintf("load balancer %q has a %s listener on port %d that transmits data without TLS (HITRUST 09.d)", [lb.name, upper(l.protocol), l.port])
}

deny contains msg if {
	some lb in input.tls_endpoints.load_balancers
	some l in lb.listeners
	encrypted_protocol(l)
	not tls12plus(l)
	msg := sprintf("load balancer %q listener on port %d uses SSL policy %q which permits TLS below 1.2 (HITRUST 09.d)", [lb.name, l.port, object.get(l, "ssl_policy", "<none>")])
}

plaintext_protocol(l) if upper(l.protocol) == "HTTP"

plaintext_protocol(l) if upper(l.protocol) == "TCP"

encrypted_protocol(l) if upper(l.protocol) == "HTTPS"

encrypted_protocol(l) if upper(l.protocol) == "TLS"

tls12plus(l) if tls12plus_policies[l.ssl_policy]
