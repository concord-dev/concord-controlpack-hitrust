package concord.hitrust.c09_b_data_protection_in_storage

import rego.v1

# HITRUST CSF v11 09.b — Data protection in storage. Data at rest must be
# protected by encryption. Concord verifies this technically over the storage
# inventory (input.aws_encryption.{buckets,rds_instances,ebs_volumes}): every
# S3 bucket, RDS instance, and EBS volume must have encryption-at-rest
# configured. Fail-closed: no evidence, or any unencrypted store, denies.

deny contains msg if {
	not input.aws_encryption
	msg := "no encryption evidence collected — data-at-rest protection cannot be demonstrated (HITRUST 09.b)"
}

deny contains msg if {
	some b in input.aws_encryption.buckets
	not b.encryption.configured
	msg := sprintf("S3 bucket %q has no encryption-at-rest configured (HITRUST 09.b)", [b.name])
}

deny contains msg if {
	some r in input.aws_encryption.rds_instances
	not r.encryption.configured
	msg := sprintf("RDS instance %q has no encryption-at-rest (HITRUST 09.b)", [r.identifier])
}

deny contains msg if {
	some v in input.aws_encryption.ebs_volumes
	not v.encryption.configured
	msg := sprintf("EBS volume %q has no encryption-at-rest (HITRUST 09.b)", [v.volume_id])
}
