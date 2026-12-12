variable "tenancy_ocid" {
  type = string
}

variable "region" {
  type    = string
  default = "ap-mumbai-1"
}

variable "policy_compartment_ocid" {
  type = string
}

variable "target_compartment_name" {
  type = string
}

variable "group_name" {
  type    = string
  default = "app-readers"
}
