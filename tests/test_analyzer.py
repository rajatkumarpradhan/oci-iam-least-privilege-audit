import json
import unittest

from policy import analyzer

GOOD = [
    "allow group app-readers to inspect instances in compartment app-prod",
    "allow group app-readers to read buckets in compartment app-prod",
    "allow dynamic-group ci-runners to use instances in compartment app-prod where request.principal.type = 'instance'",
]


class TestParsing(unittest.TestCase):
    def test_parses_a_group_read(self):
        parts = analyzer.parse_statement(GOOD[0])
        self.assertEqual(parts["subject_type"], "group")
        self.assertEqual(parts["subject"], "app-readers")
        self.assertEqual(parts["verb"], "inspect")
        self.assertEqual(parts["resource"], "instances")
        self.assertFalse(parts["tenancy_scope"])
        self.assertIsNone(parts["condition"])

    def test_parses_a_conditional_dynamic_group(self):
        parts = analyzer.parse_statement(GOOD[2])
        self.assertEqual(parts["subject_type"], "dynamic-group")
        self.assertIn("request.principal.type", parts["condition"])

    def test_parses_tenancy_scope(self):
        parts = analyzer.parse_statement("allow group ops to read instances in tenancy")
        self.assertTrue(parts["tenancy_scope"])

    def test_rejects_nonsense(self):
        self.assertIsNone(analyzer.parse_statement("deny group ops to read instances in tenancy"))
        self.assertIsNone(analyzer.parse_statement(""))
        self.assertIsNone(analyzer.parse_statement(None))

    def test_implied_verbs_expand(self):
        self.assertEqual(analyzer.effective_verbs("inspect"), {"inspect"})
        self.assertEqual(analyzer.effective_verbs("read"), {"inspect", "read"})
        self.assertEqual(analyzer.effective_verbs("use"), {"inspect", "read", "use"})
        self.assertEqual(analyzer.effective_verbs("manage"), {"inspect", "read", "use", "manage"})


class TestFindings(unittest.TestCase):
    def test_clean_policy_passes(self):
        self.assertEqual(analyzer.analyze(GOOD), [])

    def test_empty_list(self):
        self.assertIn("statements must be a non-empty JSON array", analyzer.analyze([]))

    def test_unparseable_statement(self):
        findings = analyzer.analyze(["allow everybody everything"])
        self.assertTrue(any("does not parse" in f for f in findings))

    def test_any_user(self):
        findings = analyzer.analyze(["allow any-user to read objects in tenancy"])
        self.assertTrue(any("any-user" in f for f in findings))

    def test_any_group(self):
        findings = analyzer.analyze(["allow any-group to inspect instances in tenancy"])
        self.assertTrue(any("any-group" in f for f in findings))

    def test_manage_all_resources(self):
        findings = analyzer.analyze(["allow group admins to manage all-resources in tenancy"])
        self.assertTrue(any("manage all-resources" in f for f in findings))

    def test_tenancy_write_without_condition(self):
        findings = analyzer.analyze(["allow group ci to use instances in tenancy"])
        self.assertTrue(any("no condition" in f for f in findings))

    def test_tenancy_write_with_condition_is_allowed(self):
        findings = analyzer.analyze(
            ["allow group ci to use instances in tenancy where request.principal.type = 'instance'"]
        )
        self.assertEqual(findings, [])

    def test_write_on_all_resources(self):
        findings = analyzer.analyze(["allow group devs to use all-resources in compartment dev"])
        self.assertTrue(any("should name the resource types" in f for f in findings))

    def test_duplicate_statement(self):
        findings = analyzer.analyze([GOOD[0], GOOD[0]])
        self.assertTrue(any("duplicate" in f for f in findings))

    def test_several_problems_at_once(self):
        findings = analyzer.analyze([
            "allow any-user to manage all-resources in tenancy",
            "garbage",
        ])
        self.assertGreaterEqual(len(findings), 3)


class TestSummaryAndHandle(unittest.TestCase):
    def test_summary_counts(self):
        summary = analyzer.summarize(GOOD)
        self.assertEqual(summary["parsed"], 3)
        self.assertEqual(summary["by_verb"]["inspect"], 1)
        self.assertEqual(summary["by_verb"]["read"], 1)
        self.assertEqual(summary["by_verb"]["use"], 1)
        self.assertEqual(summary["conditional"], 1)
        self.assertEqual(summary["tenancy_scoped"], 0)

    def test_handle_good(self):
        out = analyzer.handle(json.dumps({"statements": GOOD}))
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["summary"]["parsed"], 3)

    def test_handle_bad(self):
        out = analyzer.handle(json.dumps({"statements": ["allow any-user to read objects in tenancy"]}))
        self.assertEqual(out["verdict"], "fail")

    def test_handle_invalid_json(self):
        self.assertEqual(analyzer.handle("{")["error"], "invalid JSON")

    def test_handle_non_object(self):
        self.assertEqual(analyzer.handle("[]")["error"], "document must be a JSON object")


if __name__ == "__main__":
    unittest.main()
