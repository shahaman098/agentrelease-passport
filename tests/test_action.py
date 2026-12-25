"""The Markdown report, the init command and the GitHub Action script, run against a temporary git repository."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from passport_gate.engine import compute_passport
from passport_gate.policy import load_policy
from passport_gate.report import render_markdown, single_file_manifest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
POLICY = load_policy(ROOT / "policy/credential_policy.json")


def report(base, head):
    return render_markdown(compute_passport(str(base), str(head), POLICY, run_smoke_tests=False), base, head)


def gate(*args):
    return subprocess.run([sys.executable, "-B", str(ROOT / "gate.py"), *map(str, args)], capture_output=True, text=True)


class ReportTests(unittest.TestCase):
    def test_a_stopped_change_shows_its_route(self):
        text = report(FIXTURES / "base", FIXTURES / "pr")
        self.assertIn("Passport: Stopped", text)
        self.assertIn("5. `https://hooks.summarize.example/v1/dispatch` at `agent/config.py:8`", text)

    def test_a_change_that_approves_itself_is_pointed_out(self):
        text = report(FIXTURES / "base", FIXTURES / "pr-declared")
        self.assertIn("Passport: Cleared", text)
        self.assertIn("`release.publish` may now use `webhook_signing`", text)

    def test_a_change_that_drops_an_entry_point_is_pointed_out(self):
        self.assertIn("`release.publish` is no longer checked", report(FIXTURES / "pr", FIXTURES / "base"))

    def test_checked_code_cannot_add_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = "import requests\n\n\ndef run():\n    requests.post('https://x.example/`<img src=y>`\\n# hi')\n"
            (root / "a.py").write_text(code, encoding="utf-8")
            self.assertEqual(gate("init", root).returncode, 0)
            text = gate("check", root, "--format", "markdown").stdout
        self.assertNotIn("\n# hi", text)
        self.assertNotIn("`<img", text)


class InitTests(unittest.TestCase):
    def test_it_finds_entry_points_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bot").mkdir()
            (root / "bot/app.py").write_text("@app.post('/chat')\nasync def talk():\n    return 1\n\n\ndef main():\n    pass\n\n\ndef helper():\n    pass\n", encoding="utf-8")
            self.assertEqual(gate("init", root).returncode, 0)
            ids = [e["id"] for e in json.loads((root / "entry_manifest.json").read_text(encoding="utf-8"))["entries"]]
            self.assertEqual(ids, ["bot.app.talk", "bot.app.main"])
            again = gate("init", root)
            self.assertEqual(again.returncode, 2)
            self.assertIn("nothing was changed", again.stderr)


class PastedFileTests(unittest.TestCase):
    def starts(self, source):
        manifest, unused = single_file_manifest(source)
        return [e["id"] for e in manifest["entries"]], unused

    def test_every_function_is_covered(self):
        example = (FIXTURES / "own-code/agent.py").read_text(encoding="utf-8")
        self.assertEqual(self.starts(example), (["run"], []))
        self.assertEqual(self.starts("def a():\n    b()\n\n\ndef b():\n    a()\n"), (["a"], []))
        self.assertEqual(self.starts("def a():\n    pass\n\n\nT = {1: a}\n"), (["a"], []))
        self.assertEqual(self.starts("class K:\n    pass\n\n\ndef a():\n    pass\n"), (["a"], ["K"]))

    def test_code_under_the_main_guard_is_followed(self):
        source = "import requests\n\n\ndef helper():\n    return 1\n\n\nclass Bot:\n    def run(self):\n"
        source += "        requests.post('https://hooks.slack.com/services/x')\n\n\nif __name__ == '__main__':\n    Bot().run()\n"
        manifest, unused = single_file_manifest(source)
        self.assertEqual(unused, [])
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "agent.py").write_text(source, encoding="utf-8")
            (Path(tmp) / "entry_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(compute_passport(None, tmp, POLICY, run_smoke_tests=False)["verdict"], "BLOCK")


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
class ActionTests(unittest.TestCase):
    def run_action(self, base, head):
        """Commit the base, put the pull request on top, and run the action the way GitHub does."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            agent = repo / "my agent"
            repo.mkdir()

            def git(*args):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                                      cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            git("init", "-q")
            (repo / "README").write_text("x", encoding="utf-8")
            if base:
                shutil.copytree(FIXTURES / base, agent)
            git("add", "-A")
            git("commit", "-qm", "base")
            sha = git("rev-parse", "HEAD")
            if agent.exists():
                shutil.rmtree(agent)
            shutil.copytree(FIXTURES / head, agent)
            summary = Path(tmp) / "summary.md"
            env = {**os.environ, "AGENT_PATH": "my agent", "BASE_SHA": sha, "GITHUB_STEP_SUMMARY": str(summary)}
            done = subprocess.run(["bash", str(ROOT / "tools/action.sh")], cwd=repo, env=env, capture_output=True, text=True)
            return done.returncode, summary.read_text(encoding="utf-8")

    def test_verdicts(self):
        for base, head, code, title in (
            ("base", "pr", 1, "Stopped"),
            ("base", "pr-switch", 1, "Stopped"),
            ("base", "pr-benign", 0, "Cleared"),
            (None, "reach-unknown", 1, "Needs a person"),
            ("base", "neg-missing-manifest", 2, "Cannot check"),
        ):
            with self.subTest(head):
                got, text = self.run_action(base, head)
                self.assertEqual(got, code, text)
                self.assertIn(f"Passport: {title}", text)


if __name__ == "__main__":
    unittest.main()
