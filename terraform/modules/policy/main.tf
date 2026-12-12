resource "oci_identity_group" "readers" {
  name        = var.group_name
  description = "Read-only access to app resources"

  freeform_tags = {
    project = "oci-iam-least-privilege-audit"
  }
}

resource "oci_identity_policy" "reader_access" {
  compartment_id = var.policy_compartment_ocid
  name           = "app-readers-least-privilege"
  description    = "Scoped read access for the app-readers group"

  statements = [
    "allow group ${var.group_name} to inspect instances in compartment ${var.target_compartment_name}",
    "allow group ${var.group_name} to read buckets in compartment ${var.target_compartment_name}",
    "allow group ${var.group_name} to read objects in compartment ${var.target_compartment_name}",
  ]

  freeform_tags = {
    project = "oci-iam-least-privilege-audit"
  }
}
