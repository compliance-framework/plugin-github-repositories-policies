package compliance_framework.repository_direct_collaborators_read_only_test

import data.compliance_framework.repository_direct_collaborators_read_only as policy

_user(permissions) := {"login": "alice", "permissions": permissions}

test_violate_when_user_can_push if {
	some v, _ in policy.violation with input as {"collaborators": [_user({"pull": true, "push": true, "admin": false})]}
	v.id == "direct_collaborator_can_write"
}

test_violate_when_user_is_admin if {
	count(policy.violation) == 1 with input as {"collaborators": [_user({"pull": true, "admin": true})]}
}

test_pass_when_user_can_only_read if {
	count(policy.violation) == 0 with input as {"collaborators": [_user({"pull": true, "push": false, "admin": false})]}
}

test_pass_without_collaborators if {
	count(policy.violation) == 0 with input as {"collaborators": []}
	not policy.skip_reason with input as {"collaborators": []}
}

test_skip_when_unavailable if {
	policy.skip_reason with input as {"collaborators": null}
	count(policy.violation) == 0 with input as {"collaborators": null}
}
