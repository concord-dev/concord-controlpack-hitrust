package concord.hitrust.c01_b_multi_factor_authentication

import rego.v1

# HITRUST CSF v11 01.b — Multi-factor authentication is enforced for privileged
# and remote access. Concord verifies this technically over the IAM credential
# report (input.credentials.users[]): every IAM user with a console password
# must have an active MFA device. Root MFA is covered separately. Fail-closed:
# no credential report is a denial. Adapted from CIS AWS 1.10.

deny contains msg if {
	not input.credentials
	msg := "no IAM credential report collected — MFA enforcement cannot be demonstrated (HITRUST 01.b)"
}

deny contains msg if {
	some u in input.credentials.users
	u.user != "<root_account>"
	u.password_enabled == true
	u.mfa_active == false
	msg := sprintf("user %q has console access but no MFA device — enroll an MFA factor or disable console login (HITRUST 01.b)", [u.user])
}
