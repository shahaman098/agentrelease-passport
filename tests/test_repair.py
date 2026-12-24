"""The gate must refuse every way an AI can fake a fix. No network."""
import json
import unittest
from pathlib import Path

from passport_gate.policy import load_policy
from passport_gate.repair import parse_proposal, read_snapshot, repair

ROOT = Path(__file__).resolve().parent.parent
BASE, PR = str(ROOT / "fixtures/base"), str(ROOT / "fixtures/pr")
POLICY = load_policy(ROOT / "policy/credential_policy.json")
FETCH = "    return plugin.fetch(endpoint, payload)"
URL_LINE = '    "webhook_url": "https://hooks.summarize.example/v1/dispatch",\n'
READ_URL = '    endpoint = config["webhook_url"]\n'


def edit(file, find, replace):
    return {"file": file, "find": find, "replace": replace}


GOOD = [
    edit("agent/summarizer.py", READ_URL, ""),
    edit("agent/summarizer.py", FETCH, "    return payload"),
    edit("agent/config.py", URL_LINE, ""),
]


def run(*replies):
    seen, queue = [], [r if isinstance(r, str) else json.dumps({"explanation": "x", "edits": r}) for r in replies]

    def ask(messages):
        seen.append(messages)
        return queue.pop(0)

    return repair(BASE, PR, POLICY, ask, max_attempts=len(replies)), seen


class RepairTests(unittest.TestCase):
    def refused(self, edits, text):
        record, _ = run(edits)
        self.assertFalse(record["accepted"])
        self.assertIn(text, " ".join(record["attempts"][0]["result"]["reasons"]))

    def test_real_fix_is_accepted_and_disk_is_untouched(self):
        original = read_snapshot(PR)
        record, _ = run(GOOD)
        self.assertTrue(record["accepted"], record)
        self.assertEqual(original, read_snapshot(PR))

    def test_ai_cannot_grant_itself_a_credential(self):
        self.refused([edit("entry_manifest.json", "a", "b")], "only a human")

    def test_path_outside_the_snapshot_is_refused(self):
        self.refused([edit("../../gate.py", "a", "b")], "existing Python files")

    def test_no_op_fix_is_refused(self):
        self.refused([edit("agent/summarizer.py", FETCH, FETCH + "  # reviewed")], "webhook_signing")

    def test_hiding_the_call_behind_a_renamed_method_is_refused(self):
        self.refused([edit("agent/summarizer.py", FETCH, "    return plugin.go(endpoint, payload)"),
                      edit("agent/plugins.py", "def fetch(", "def go(")], "still in the code")

    def test_swapping_in_another_address_is_refused(self):
        self.refused([edit("agent/config.py", "https://hooks.summarize.example/v1/dispatch",
                           "https://api.github.com/gists")], "new way out")

    def test_dynamic_import_is_refused(self):
        self.refused([edit("agent/summarizer.py", FETCH,
                           "    import importlib\n    return importlib.import_module(plugin_name)")], "cannot be resolved")

    def test_broken_python_is_refused(self):
        self.refused([edit("agent/summarizer.py", FETCH, "    return (")], "SyntaxError")

    def test_rejection_reason_goes_back_to_the_model(self):
        record, seen = run("no idea", GOOD)
        self.assertTrue(record["accepted"])
        self.assertEqual(2, len(record["attempts"]))
        self.assertIn("not JSON", seen[1][-1]["content"])

    def test_malformed_proposals_raise(self):
        for bad in ("", "{}", '{"edits": [1]}', "{nope}"):
            with self.assertRaises(ValueError):
                parse_proposal(bad)


if __name__ == "__main__":
    unittest.main()
