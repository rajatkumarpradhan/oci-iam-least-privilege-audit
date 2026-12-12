# oci-iam-least-privilege-audit

A least-privilege **OCI IAM policy** in Terraform, plus a dependency-free Python analyzer that reads policy statements and reports the ones that are broader than they look.

The Terraform is the example; the analyzer is the tool you keep using. It also runs over the Terraform's own statements in CI, so the example cannot drift into a bad grant without a test failing.

Code and local tests only. Nothing here is deployed.

## Deployment status

**Not deployed. No group or policy in this repository exists in any tenancy.**

- The Terraform is formatted, initialized with `-backend=false`, validated, and exercised with `terraform test` against a **mocked provider** (`mock_provider "oci"`). Mocked applies prove the wiring and the assertions, not that a live tenancy accepts the statements.
- Applying this for real creates an IAM group and a policy, which is an access-control change in someone's tenancy. That needs an owner's decision and a plan review, not a test run.
- The analyzer runs offline on text. `policy/sample_policies.json` is a **simulated** list of statements, not exported from a tenancy.
- The analyzer cannot see the rest of a tenancy. A statement that looks fine here can still be redundant with another policy; only the live tenancy answers that.

## What it builds

```
terraform/
  modules/policy/          oci_identity_group + oci_identity_policy, compartment-scoped
  environments/dev/        wires the module, tfvars example, terraform test
policy/
  analyzer.py              statement parser and least-privilege checks
  sample_policies.json     simulated sample input
tests/
  test_analyzer.py
  test_hcl_hygiene.py      includes running the analyzer over the Terraform statements
```

### The policy

Three statements, all compartment-scoped, all read-only:

```
allow group app-readers to inspect instances in compartment app-prod
allow group app-readers to read buckets in compartment app-prod
allow group app-readers to read objects in compartment app-prod
```

`terraform test` asserts the count, that every statement is compartment-scoped, that none targets `any-user` or `any-group`, that none uses `manage`, that none uses `all-resources`, and that the group name variable reaches the statements.

### The analyzer

```bash
python3 policy/analyzer.py < policy/sample_policies.json
```

It parses statements of the form `allow <subject> to <verb> <resource> in <scope> [where <condition>]` and flags:

- statements that do not parse at all (a typo in a policy is usually a grant that does nothing, or one nobody reviewed).
- `any-user` or `any-group` subjects.
- `manage all-resources`.
- tenancy-wide `use` or `manage` with no `where` condition.
- `use` or `manage` on `all-resources` instead of named resource types.
- duplicates.

It also expands verbs, because in OCI they nest:

| Granted | Actually includes |
| --- | --- |
| `inspect` | inspect |
| `read` | inspect, read |
| `use` | inspect, read, use |
| `manage` | inspect, read, use, manage |

Output includes a summary (`parsed`, counts by verb, how many statements are tenancy-scoped, how many are conditional) so a review can see the shape of a policy at a glance.

## Tests

```bash
python3 -m unittest discover -s tests -v          # 31 tests
terraform fmt -check -recursive terraform
terraform -chdir=terraform/environments/dev init -backend=false
terraform -chdir=terraform/environments/dev validate
terraform -chdir=terraform/environments/dev test    # 2 runs, 7 assertions
```

- `test_analyzer.py` (21 tests): parsing of group, dynamic-group, any-user and tenancy-scoped statements, verb expansion, every finding, duplicates, the summary counts, and the CLI entry point.
- `test_hcl_hygiene.py` (10 tests): no real OCIDs or key material, no `terraform.tfvars`, module files present, group and policy both created, environment wires the module, workflow exists, and the Terraform's own three statements run through the analyzer with zero findings.
- `tests/architecture.tftest.hcl`: 2 runs, 7 assertions on the mocked provider.

That last test is the useful one: it closes the loop between the HCL and the analyzer, so a future edit that adds `manage all-resources` to the module fails CI twice.

## Using it for real (not done here)

1. Read the policy in your own tenancy. The analyzer is a second opinion, not a substitute.
2. Run it over every policy you have: collect the statements from the console or API, put them in a JSON file, and look at the findings.
3. Fix in order: `any-user` first, then `manage all-resources`, then tenancy-wide writes without conditions.
4. Re-run after changes. A clean run means the statements are scoped; it does not mean the group has no other grants.

## License

MIT.
