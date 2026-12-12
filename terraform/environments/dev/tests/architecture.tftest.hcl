mock_provider "oci" {}

variables {
  tenancy_ocid            = "ocid1.tenancy.oc1..tftestplaceholder"
  policy_compartment_ocid = "ocid1.compartment.oc1..tftestplaceholder"
  target_compartment_name = "app-prod"
}

run "policy_is_least_privilege" {
  command = apply

  assert {
    condition     = output.policy_surface.statement_count == 3
    error_message = "Expected three scoped statements."
  }

  assert {
    condition     = output.policy_surface.all_compartment_scoped
    error_message = "Every statement must be scoped to a compartment, not the whole tenancy."
  }

  assert {
    condition     = output.policy_surface.no_any_user
    error_message = "No statement may target any-user or any-group."
  }

  assert {
    condition     = output.policy_surface.no_manage
    error_message = "Read access must not need manage."
  }

  assert {
    condition     = output.policy_surface.no_all_resources
    error_message = "Statements must name resource types, not all-resources."
  }

  assert {
    condition     = length(output.policy_surface.verbs) == 2
    error_message = "Expected exactly inspect and read verbs."
  }
}

run "group_name_flows_into_statements" {
  command = apply

  variables {
    group_name = "audit-team"
  }

  assert {
    condition     = can(regex("group audit-team", output.statements[0]))
    error_message = "The group name variable must reach the statements."
  }
}
