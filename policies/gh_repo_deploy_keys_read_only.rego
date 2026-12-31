package compliance_framework.repository_deploy_keys_read_only

risk_templates := [{
	"name": "Deploy key can write to the repository",
	"title": "A Leaked Deploy Key Lets Anyone Change the Code",
	"statement": "A deploy key belongs to no user, does not expire, and often lies on a server. With write access, whoever gets hold of it can push code without an account.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["deploy_key_can_write"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-732",
		"title": "Incorrect Permission Assignment for Critical Resource",
		"url": "https://cwe.mitre.org/data/definitions/732.html",
	}],
	"remediation": {
		"title": "Make every deploy key read-only",
		"description": "Replace deploy keys that can write with read-only ones, or with a GitHub App for what has to write.",
		"tasks": [
			{"title": "Navigate to the repository's Settings > Deploy keys"},
			{"title": "Add a read-only key in the place of each key that can write"},
			{"title": "Delete the keys that can write"},
		],
	},
}]

_deploy_keys := object.get(input, "deploy_keys", null)

# An empty list is an answer from GitHub (there are no keys); anything that is not a list is missing data.
skip_reason := "The deploy keys of the repository are unavailable (the plugin version may not collect them, or the credential may lack the Administration permission)." if {
	not is_array(_deploy_keys)
}

violation[{"id": "deploy_key_can_write", "remarks": sprintf("Deploy key %q can write to the repository.", [key.title])}] if {
	not skip_reason
	some key in _deploy_keys
	key.read_only == "false"
}

title := "Deploy keys can only read the repository"
description := "Every deploy key of the repository must be read-only."
