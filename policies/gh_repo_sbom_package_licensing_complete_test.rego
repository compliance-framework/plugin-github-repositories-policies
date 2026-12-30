package compliance_framework.sbom_package_licensing_complete_test

import data.compliance_framework.sbom_package_licensing_complete as policy

test_missing_license_detected_violation if {
	inp := {"sbom": {"sbom": {"packages": [
		{"name": "a"},
		{"name": "b", "licenseConcluded": "NOASSERTION"},
		{"name": "c", "licenseConcluded": "MIT"},
	]}}}
	v := count(policy.violation) with input as inp
	v == 1
}

test_all_packages_have_license_ok if {
	inp := {"sbom": {"sbom": {"packages": [
		{"name": "a", "licenseConcluded": "MIT"},
		{"name": "b", "licenseConcluded": "Apache-2.0"},
	]}}}
	v := count(policy.violation) with input as inp
	v == 0
}

test_violation_when_repository_has_no_sbom if {
	violations := policy.violation with input as {"settings": {"full_name": "org/repo"}, "sbom": null}
	count(violations) == 1
	violations[{"id": "sbom_absent"}]
}

test_violation_when_license_is_left_out_or_empty if {
	every pkg in [{"name": "a"}, {"name": "a", "licenseConcluded": ""}] {
		violations := policy.violation with input as {"settings": {"full_name": "org/repo"}, "sbom": {"sbom": {"packages": [pkg]}}}
		count(violations) == 1
		violations[{"id": "package_missing_license"}]
	}
}
