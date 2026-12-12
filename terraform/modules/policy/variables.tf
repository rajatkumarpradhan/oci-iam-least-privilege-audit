variable "policy_compartment_ocid" {
  type        = string
  description = "Compartment that holds the policy object itself."
}

variable "target_compartment_name" {
  type        = string
  description = "Compartment the statements grant access in."
}

variable "group_name" {
  type    = string
  default = "app-readers"
}
