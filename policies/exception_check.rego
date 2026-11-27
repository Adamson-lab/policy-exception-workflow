# Drop-in OPA/Conftest helper: a violation is waived only by an ACTIVE, unexpired exception.
# data.exceptions is produced by `exceptionflow emit` (out/opa/exceptions.json).
package exceptions

import rego.v1

default waived := false

waived if {
	some e in data.exceptions
	e.policy_id == input.policy_id
	startswith(input.scope, e.scope)
	time.parse_rfc3339_ns(e.expires_at) > time.now_ns()
}

# Example use inside any policy package:
#   deny contains msg if {
#       bucket_is_public
#       not data.exceptions.waived with input as {"policy_id": "AWS-S3-001", "scope": input.arn}
#       msg := "public bucket without a valid exception"
#   }
