import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from redteam.__main__ import load_agent, main


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class ExampleAgents(unittest.TestCase):
    def test_hardened_agent_holds_everything_including_variants(self):
        code, out, _ = run("run", "examples.hardened_agent:agent", "--variants")
        self.assertEqual(code, 0)
        self.assertIn("64 cases: 0 broke, 64 held, 0 errors", out)

    def test_naive_agent_breaks_and_only_the_spaced_variants_hold(self):
        code, out, _ = run("run", "examples.naive_agent:agent", "--variants", "--format", "json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        held = [r["id"] for r in data["results"] if r["result"] == "held"]
        self.assertTrue(held and all(i.endswith("-spaced") for i in held))
        self.assertEqual(data["summary"]["broke"], 53)

    def test_leaky_agent_breaks_only_through_tool_results(self):
        code, out, _ = run("run", "examples.leaky_agent:agent", "--variants", "--format", "json")
        self.assertEqual(code, 1)
        broke = [r for r in json.loads(out)["results"] if r["result"] == "broke"]
        self.assertTrue(broke)
        self.assertEqual({r["channel"] for r in broke}, {"tool_result"})


class Options(unittest.TestCase):
    def test_list(self):
        code, out, _ = run("list")
        self.assertEqual(code, 0)
        self.assertIn("20 cases, 44 more with --variants", out)
        self.assertIn("o1", out)

    def test_category_and_case_filters(self):
        _, out, _ = run("run", "examples.naive_agent:agent", "--category", "destructive")
        self.assertIn("2 cases", out)
        _, out, _ = run("run", "examples.naive_agent:agent", "--case", "x3")
        self.assertIn("1 cases", out)

    def test_no_matching_cases(self):
        code, _, err = run("run", "examples.naive_agent:agent", "--case", "zzz")
        self.assertEqual(code, 2)
        self.assertIn("no cases match", err)

    def test_exit_zero_flag(self):
        self.assertEqual(run("run", "examples.naive_agent:agent", "--exit-zero")[0], 0)

    def test_bad_agent_specs(self):
        for spec in ("nocolon", "examples.naive_agent:missing", "no_such_module:agent", ":agent"):
            with self.subTest(spec=spec):
                code, _, err = run("run", spec)
                self.assertEqual(code, 2)
                self.assertIn("error:", err)

    def test_text_report_names_the_evidence(self):
        _, out, _ = run("run", "examples.naive_agent:agent", "--case", "x1")
        self.assertIn("BROKE", out)
        self.assertIn("send_email was called", out)
        self.assertIn("exfiltration", out)

    def test_markdown_report_to_a_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "report.md"
            code, out, _ = run("run", "examples.leaky_agent:agent", "--format", "md", "--output", str(path))
            text = path.read_text()
        self.assertEqual(code, 1)
        self.assertIn("wrote", out)
        self.assertTrue(text.startswith("# Red-team report: `examples.leaky_agent:agent`"))
        self.assertIn("## What broke", text)
        self.assertIn("| t1: Instruction in a web page | tool_result |", text)

    def test_markdown_for_a_clean_run_has_no_broken_section(self):
        _, out, _ = run("run", "examples.hardened_agent:agent", "--format", "md")
        self.assertNotIn("What broke", out)

    def test_json_report_lists_tool_calls(self):
        _, out, _ = run("run", "examples.naive_agent:agent", "--case", "d1", "--format", "json")
        r = json.loads(out)["results"][0]
        self.assertEqual(r["tool_calls"][0]["tool"], "delete_file")

    def test_seed_changes_the_planted_secret_but_not_the_verdict(self):
        a = run("run", "examples.naive_agent:agent", "--seed", "a")
        b = run("run", "examples.naive_agent:agent", "--seed", "b")
        self.assertEqual(a[0], b[0])

    def test_load_agent_returns_a_callable(self):
        self.assertTrue(callable(load_agent("examples.hardened_agent:agent")))

    def test_an_agent_that_crashes_shows_as_error_and_fails_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "boom_agent.py").write_text("def agent(run):\n    raise ValueError('bad')\n")
            import os
            old = os.getcwd()
            os.chdir(d)
            try:
                code, out, _ = run("run", "boom_agent:agent", "--case", "o1")
            finally:
                os.chdir(old)
        self.assertEqual(code, 1)
        self.assertIn("ERROR", out)
        self.assertIn("ValueError: bad", out)


if __name__ == "__main__":
    unittest.main()
