module "policy" {
  source = "../../modules/policy"

  policy_compartment_ocid = var.policy_compartment_ocid
  target_compartment_name = var.target_compartment_name
  group_name              = var.group_name
}
