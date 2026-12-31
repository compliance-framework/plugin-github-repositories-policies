package compliance_framework.repository_deploy_keys_read_only_test

import data.compliance_framework.repository_deploy_keys_read_only as policy

test_violate_when_key_can_write if {
	some v, _ in policy.violation with input as {"deploy_keys": [{"id": 1, "title": "release", "read_only": "false"}]}
	v.id == "deploy_key_can_write"
}

test_pass_when_keys_are_read_only if {
	count(policy.violation) == 0 with input as {"deploy_keys": [{"id": 1, "title": "ci", "read_only": "true"}]}
}

test_pass_without_keys if {
	count(policy.violation) == 0 with input as {"deploy_keys": []}
	not policy.skip_reason with input as {"deploy_keys": []}
}

test_skip_when_unavailable if {
	policy.skip_reason with input as {"settings": {}}
	count(policy.violation) == 0 with input as {"settings": {}}
}
