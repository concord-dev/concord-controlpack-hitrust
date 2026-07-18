package concord.hitrust.c01_e_password_management

import rego.v1

# HITRUST CSF v11 01.e — Password management. Password policy must enforce
# length, complexity, rotation, and reuse-prevention minimums. Concord verifies
# this technically over the AWS IAM account password policy
# (input.password_policy). Fail-closed: no policy configured is a denial.
# Thresholds track HITRUST/CIS and can be tightened via concord.yaml params.

default min_length := 14

min_length := x if {
	x := input._concord.params.min_length
}

default max_age_days := 90

max_age_days := x if {
	x := input._concord.params.max_age_days
}

default reuse_prevention := 24

reuse_prevention := x if {
	x := input._concord.params.reuse_prevention
}

deny contains msg if {
	not input.password_policy
	msg := "no IAM password policy evidence collected (HITRUST 01.e)"
}

deny contains msg if {
	input.password_policy.configured == false
	msg := "no IAM account password policy is configured (HITRUST 01.e)"
}

deny contains msg if {
	p := input.password_policy.policy
	p.minimum_password_length < min_length
	msg := sprintf("minimum_password_length is %d, must be >= %d (HITRUST 01.e)", [p.minimum_password_length, min_length])
}

deny contains msg if {
	p := input.password_policy.policy
	p.require_symbols == false
	msg := "require_symbols is false (HITRUST 01.e requires symbols)"
}

deny contains msg if {
	p := input.password_policy.policy
	p.require_numbers == false
	msg := "require_numbers is false (HITRUST 01.e requires digits)"
}

deny contains msg if {
	p := input.password_policy.policy
	p.require_uppercase_characters == false
	msg := "require_uppercase_characters is false (HITRUST 01.e requires uppercase)"
}

deny contains msg if {
	p := input.password_policy.policy
	p.require_lowercase_characters == false
	msg := "require_lowercase_characters is false (HITRUST 01.e requires lowercase)"
}

deny contains msg if {
	p := input.password_policy.policy
	p.expire_passwords == false
	msg := sprintf("expire_passwords is false; max_password_age must be <= %d days (HITRUST 01.e)", [max_age_days])
}

deny contains msg if {
	p := input.password_policy.policy
	p.expire_passwords == true
	p.max_password_age > max_age_days
	msg := sprintf("max_password_age is %d, must be <= %d days (HITRUST 01.e)", [p.max_password_age, max_age_days])
}

deny contains msg if {
	p := input.password_policy.policy
	p.password_reuse_prevention < reuse_prevention
	msg := sprintf("password_reuse_prevention is %d, must remember >= %d previous passwords (HITRUST 01.e)", [p.password_reuse_prevention, reuse_prevention])
}
