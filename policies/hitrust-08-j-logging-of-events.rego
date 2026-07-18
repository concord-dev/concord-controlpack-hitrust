package concord.hitrust.c08_j_logging_of_events

import rego.v1

# HITRUST CSF v11 08.j — Logging of events. Audit logs recording user
# activities, exceptions, and security events must be produced and retained.
# Concord verifies this technically over CloudTrail (input.cloudtrail.trails[]):
# at least one multi-region trail must be actively logging with log-file
# validation enabled. Fail-closed: no evidence or no qualifying trail denies.

deny contains msg if {
	not input.cloudtrail
	msg := "no CloudTrail evidence collected — event logging cannot be demonstrated (HITRUST 08.j)"
}

deny contains msg if {
	count(input.cloudtrail.trails) == 0
	msg := "no CloudTrail trails exist — no account-wide event log is produced (HITRUST 08.j)"
}

deny contains msg if {
	count(qualifying_trails) == 0
	msg := "no CloudTrail trail is simultaneously multi-region, logging, and log-file-validated (HITRUST 08.j)"
}

qualifying_trails contains trail if {
	some trail in input.cloudtrail.trails
	trail.is_multi_region == true
	trail.is_logging == true
	trail.log_file_validation_enabled == true
}
