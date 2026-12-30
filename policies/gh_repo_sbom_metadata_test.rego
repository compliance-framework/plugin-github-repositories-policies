package compliance_framework.sbom_metadata_test

import data.compliance_framework.sbom_metadata as policy

# Generate a recent timestamp (1 day ago) dynamically
recent_timestamp := time.format(time.now_ns() - (((((24 * 60) * 60) * 1000) * 1000) * 1000))

test_metadata_ok if {
	inp := {"sbom": {"sbom": {"spdxVersion": "SPDX-2.3", "documentNamespace": "ns", "creationInfo": {"created": recent_timestamp}}}}
	v := count(policy.violation) with input as inp
	v == 0
}

test_missing_namespace_violation if {
	inp := {"sbom": {"sbom": {"spdxVersion": "SPDX-2.3", "documentNamespace": "", "creationInfo": {"created": recent_timestamp}}}}
	v := count(policy.violation) with input as inp
	v == 1
}

test_old_sbom_violation if {
	inp := {"sbom": {"sbom": {"spdxVersion": "SPDX-2.3", "documentNamespace": "ns", "creationInfo": {"created": "2000-01-01T00:00:00Z"}}}}
	v := count(policy.violation) with input as inp
	v == 1
}

test_spdx_22_ok if {
	inp := {"sbom": {"sbom": {"spdxVersion": "SPDX-2.2", "documentNamespace": "ns", "creationInfo": {"created": recent_timestamp}}}}
	v := count(policy.violation) with input as inp
	v == 0
}

test_violation_when_repository_has_no_sbom if {
	violations := policy.violation with input as {"settings": {"full_name": "org/repo"}, "sbom": null}
	count(violations) == 1
	violations[{"id": "sbom_absent"}]
}

# The names of the risk templates for the violations of an input. CCF takes a template without violation_ids for every
# violation.
risks(inp) := {t.name |
	some v, _ in policy.violation with input as inp
	some t in policy.risk_templates
	object.get(t, "violation_ids", [v.id])[_] == v.id
}

test_absent_or_invalid_sbom_has_the_metadata_risk_only if {
	valid := {"spdxVersion": "SPDX-2.3", "documentNamespace": "ns", "creationInfo": {"created": recent_timestamp}}
	every sbom in [
		null,
		{"sbom": object.union(valid, {"spdxVersion": "SPDX-1.0"})},
		{"sbom": object.union(valid, {"documentNamespace": ""})},
	] {
		risks({"sbom": sbom}) == {"SBOM is absent or has invalid metadata"}
	}
}

test_stale_sbom_has_the_stale_risk_only if {
	risks({"sbom": {"sbom": {"spdxVersion": "SPDX-2.3", "documentNamespace": "ns", "creationInfo": {"created": "2000-01-01T00:00:00Z"}}}}) == {"SBOM is stale"}
}
