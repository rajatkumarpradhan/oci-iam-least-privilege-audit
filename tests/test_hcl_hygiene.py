import os
import re
import unittest

from policy import analyzer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE = os.path.join(ROOT, "terraform", "modules", "policy")
ENV = os.path.join(ROOT, "terraform", "environments", "dev")

OCID_RE = re.compile(r"ocid1\.[a-z0-9]+\.oc1\.[a-z0-9-]+\.[a-z0-9]{20,}", re.I)
KEY_RE = re.compile(r"BEGIN (RSA |EC )?PRIVATE KEY-----\n[A-Za-z0-9+/=]{40,}")


def tf_files():
    for base in (MODULE, ENV):
        for dirpath, _dirs, files in os.walk(base):
            for name in files:
                if name.endswith(".tf"):
                    yield os.path.join(dirpath, name)


class TestNoSecrets(unittest.TestCase):
    def test_no_real_ocids(self):
        for path in tf_files():
            with open(path) as fh:
                self.assertEqual(OCID_RE.findall(fh.read()), [], path)

    def test_no_key_material(self):
        for path in tf_files():
            with open(path) as fh:
                self.assertIsNone(KEY_RE.search(fh.read()), path)

    def test_tfvars_not_committed(self):
        self.assertFalse(os.path.exists(os.path.join(ENV, "terraform.tfvars")))


class TestStructure(unittest.TestCase):
    def test_module_files(self):
        for name in ("versions.tf", "variables.tf", "main.tf", "outputs.tf"):
            self.assertTrue(os.path.exists(os.path.join(MODULE, name)), name)

    def test_creates_group_and_policy(self):
        with open(os.path.join(MODULE, "main.tf")) as fh:
            body = fh.read()
        self.assertIn("oci_identity_group", body)
        self.assertIn("oci_identity_policy", body)

    def test_environment_wires_module(self):
        with open(os.path.join(ENV, "main.tf")) as fh:
            self.assertIn('source = "../../modules/policy"', fh.read())

    def test_workflow_exists(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, ".github", "workflows", "ci.yml")))


class TestStatementsPassTheAnalyzer(unittest.TestCase):
    """The Terraform statements are fed to the analyzer and must come out clean."""

    def _statements(self):
        with open(os.path.join(MODULE, "main.tf")) as fh:
            body = fh.read()
        raw = re.findall(r'"(allow [^"]+)"', body)
        return [
            s.replace("${var.group_name}", "app-readers")
             .replace("${var.target_compartment_name}", "app-prod")
            for s in raw
        ]

    def test_statements_exist(self):
        self.assertEqual(len(self._statements()), 3)

    def test_no_findings(self):
        self.assertEqual(analyzer.analyze(self._statements()), [])

    def test_no_manage_verb(self):
        for statement in self._statements():
            self.assertNotIn("manage", statement)
