output "group_id" {
  value = module.policy.group_id
}

output "policy_id" {
  value = module.policy.policy_id
}

output "statements" {
  value = module.policy.statements
}

output "policy_surface" {
  value = module.policy.test_surface
}
