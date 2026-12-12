output "group_id" {
  value = oci_identity_group.readers.id
}

output "policy_id" {
  value = oci_identity_policy.reader_access.id
}

output "statements" {
  value = oci_identity_policy.reader_access.statements
}

output "test_surface" {
  value = {
    statement_count = length(oci_identity_policy.reader_access.statements)
    all_compartment_scoped = alltrue([
      for s in oci_identity_policy.reader_access.statements : can(regex("in compartment ", s))
    ])
    no_any_user = alltrue([
      for s in oci_identity_policy.reader_access.statements : !can(regex("any-user|any-group", s))
    ])
    no_manage = alltrue([
      for s in oci_identity_policy.reader_access.statements : !can(regex("manage", s))
    ])
    no_all_resources = alltrue([
      for s in oci_identity_policy.reader_access.statements : !can(regex("all-resources", s))
    ])
    verbs = distinct([for s in oci_identity_policy.reader_access.statements : split(" ", s)[4]])
  }
}
