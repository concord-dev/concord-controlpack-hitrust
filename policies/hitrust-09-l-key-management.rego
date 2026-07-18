package concord.hitrust.c09_l_key_management

import rego.v1

# HITRUST CSF v11 09.l — Key management. Cryptographic keys must be managed
# through their lifecycle, including rotation. Concord verifies this technically
# over the KMS key inventory (input.aws_kms.keys[]): every enabled customer key
# must have automatic rotation enabled with a cadence no longer than one year.
# Fail-closed: no evidence, or an enabled key without conformant rotation,
# denies.

max_rotation_days := 365

deny contains msg if {
	not input.aws_kms
	msg := "no KMS key evidence collected — key rotation cannot be demonstrated (HITRUST 09.l)"
}

deny contains msg if {
	some k in input.aws_kms.keys
	k.key_state == "Enabled"
	not k.rotation_enabled == true
	msg := sprintf("KMS key %q does not have automatic rotation enabled (HITRUST 09.l)", [k.key_id])
}

deny contains msg if {
	some k in input.aws_kms.keys
	k.key_state == "Enabled"
	k.rotation_enabled == true
	k.rotation_period_days > max_rotation_days
	msg := sprintf("KMS key %q rotates every %d days, exceeding the %d-day maximum (HITRUST 09.l)", [k.key_id, k.rotation_period_days, max_rotation_days])
}
