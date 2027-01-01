from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from workflowguard.cli import GuardError, audit, main, parse, read_file


def workflow(body="", *, events="push"):
    return f"on: {events}\njobs:\n  safe:\n    steps:\n      - run: echo example\n" + body


class ParserTests(unittest.TestCase):
    def test_on_key_is_preserved_in_base_loader(self):
        self.assertIn("on", parse(workflow()))

    def test_anchors_aliases_and_tags_denied(self):
        for text in ("on: &event push\njobs: {}\n", "on: *unknown\njobs: {}\n",
                     "on: !!str push\njobs: {}\n", "on: push\njobs: !!python/object/apply:os.system ['echo forbidden']"):
            with self.subTest(text=text), self.assertRaises(GuardError):
                parse(text)

    def test_duplicate_merge_and_complex_keys_denied(self):
        for text in ("on: push\non: pull_request_target\njobs: {}",
                     "on: push\njobs:\n  <<: {a: b}",
                     "on: push\njobs:\n  ? [a,b]\n  : value"):
            with self.subTest(text=text), self.assertRaises(GuardError):
                parse(text)

    def test_malformed_multiple_documents_control(self):
        for text in ("on: [push\njobs: {}", "on: push\njobs: {}\n---\non: push\njobs: {}", "on: push\x00\njobs: {}"):
            with self.subTest(text=text), self.assertRaises(GuardError):
                parse(text)

    def test_node_and_depth_bounds(self):
        with patch("workflowguard.cli.MAX_DEPTH", 3), self.assertRaises(GuardError):
            parse(workflow())
        with patch("workflowguard.cli.MAX_NODES", 5), self.assertRaises(GuardError):
            parse(workflow())


class AuditTests(unittest.TestCase):
    def test_three_review_findings(self):
        text = "on: pull_request_target\npermissions: write-all\njobs:\n  secret_job:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo PRIVATE_SECRET"
        result = audit(parse(text))
        self.assertEqual([x["code"] for x in result["findings"]], ["PULL_REQUEST_TARGET", "WRITE_ALL_PERMISSIONS", "UNPINNED_REFERENCE"])
        self.assertEqual(result["findings"][-1]["step"], 1)
        report = json.dumps(result)
        for value in ("secret_job", "PRIVATE_SECRET", "actions/checkout", "v4"):
            self.assertNotIn(value, report)

    def test_pinned_refs_and_read_only(self):
        text = "on: [push, pull_request]\npermissions: {contents: read}\njobs:\n  test:\n    steps:\n"
        text += "      - uses: actions/checkout@" + "a"*40 + "\n"
        text += "      - uses: docker://alpine@sha256:" + "b"*64 + "\n"
        text += "      - uses: ./.github/actions/local\n"
        self.assertEqual(audit(parse(text))["finding_count"], 0)

    def test_map_event_and_job_permissions_reusable(self):
        text = "on:\n  pull_request_target:\n    types: [opened]\njobs:\n  call:\n    permissions: {contents: write}\n    uses: owner/repo/.github/workflows/build.yml@main\n"
        result = audit(parse(text))
        self.assertEqual([x["code"] for x in result["findings"]], ["PULL_REQUEST_TARGET", "WRITE_PERMISSION", "UNPINNED_REFERENCE"])
        self.assertEqual(result["findings"][1]["job"], 1)
        self.assertIsNone(result["findings"][2]["step"])

    def test_write_scope_and_review_docker_mutable(self):
        text = "on: push\npermissions: {contents: write, actions: write}\njobs:\n  test:\n    steps:\n      - uses: docker://alpine:latest"
        self.assertEqual(audit(parse(text))["finding_count"], 2)

    def test_invalid_structure(self):
        for text in ("jobs: {}", "on: push\njobs: []", "on: push\njobs: {foo: []}",
                     "on: push\njobs: {foo: {steps: abc}}", "on: push\npermissions: invalid\njobs: {}",
                     "on: push\npermissions: {contents: [write]}\njobs: {}"):
            with self.subTest(text=text), self.assertRaises(GuardError):
                audit(parse(text))

    def test_output_bound(self):
        text = "on: push\njobs:\n  test:\n    steps:\n" + "      - uses: actions/checkout@v4\n"*5
        with patch("workflowguard.cli.MAX_FINDINGS", 2):
            report = audit(parse(text))
        self.assertEqual(report["finding_count"], 5)
        self.assertEqual(len(report["findings"]), 2)
        self.assertTrue(report["findings_truncated"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"fixture.yml"
        self.path.write_text(workflow(), encoding="utf-8")

    def run_json(self, args, code):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([*args,"--json"]), code)
        return json.loads(out.getvalue())

    def test_clean_and_read_only(self):
        before = self.path.read_bytes()
        report = self.run_json([str(self.path)], 0)
        self.assertTrue(report["complete"])
        self.assertEqual(before, self.path.read_bytes())
        self.assertNotIn(str(self.path), json.dumps(report))

    def test_finding_and_incomplete_precedence(self):
        self.path.write_text(workflow(events="pull_request_target"), encoding="utf-8")
        self.assertEqual(self.run_json([str(self.path)], 1)["finding_count"], 1)
        report = self.run_json([str(self.path),str(self.path.with_name("missing.yml"))],2)
        self.assertFalse(report["complete"])
        self.assertEqual(report["finding_count"],1)

    def test_size_encoding_and_suffix(self):
        with patch("workflowguard.cli.MAX_BYTES", 2), self.assertRaises(GuardError):
            read_file(self.path)
        self.path.write_bytes(b"\xff")
        self.assertFalse(self.run_json([str(self.path)],2)["complete"])
        self.assertFalse(self.run_json([str(self.path.with_suffix(".txt"))],2)["complete"])


if __name__ == "__main__":
    unittest.main()
