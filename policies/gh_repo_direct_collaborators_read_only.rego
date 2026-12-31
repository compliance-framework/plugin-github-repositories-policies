package compliance_framework.repository_direct_collaborators_read_only

risk_templates := [{
	"name": "Users can write to the repository without a team",
	"title": "Write Access Outside of Teams Is Missed in Access Reviews",
	"statement": "Access that a single user has is not taken away when the user changes teams, and access reviews that go through teams do not show it. Such a user can still change the code.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["direct_collaborator_can_write"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-284",
		"title": "Improper Access Control",
		"url": "https://cwe.mitre.org/data/definitions/284.html",
	}],
	"remediation": {
		"title": "Give write access through teams",
		"description": "Replace the write access of single users with membership of a team that has it.",
		"tasks": [
			{"title": "Navigate to the repository's Settings > Collaborators and teams"},
			{"title": "Add each user who needs write access to a team that has it"},
			{"title": "Remove the direct access of the user, or lower it to read"},
		],
	},
}]

_collaborators := object.get(input, "collaborators", null)

# The plugin gives null when it may not read the collaborators, and an empty list when there are none.
skip_reason := "The collaborators of the repository could not be read, so their access cannot be evaluated." if {
	not is_array(_collaborators)
}

_writers := [collaborator.login |
	some collaborator in _collaborators
	_can_write(collaborator)
]

_can_write(collaborator) if {
	some permission in ["push", "maintain", "admin"]
	collaborator.permissions[permission] == true
}

violation[{"id": "direct_collaborator_can_write", "remarks": sprintf("Users who can write without a team: %s.", [concat(", ", _writers)])}] if {
	not skip_reason
	count(_writers) == 0
}

title := "Write access to the repository is given through teams"
description := "Users who are collaborators of the repository themselves, and not through a team, may only read it."
