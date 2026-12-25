"""Offline test suite for AgentRelease Passport.

All tests use only the Python standard library and bundled fixtures. No test
opens a network connection, reads credentials, or executes snapshot code
except the declared credential-free smoke command through the smoke runner.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from passport_gate.engine import compute_passport, render_text  # noqa: E402
from passport_gate.errors import GateError  # noqa: E402
from passport_gate.policy import load_policy  # noqa: E402
from passport_gate.smoke import run_smoke, sanitized_env  # noqa: E402

FIXTURES = ROOT / "fixtures"
POLICY_PATH = ROOT / "policy" / "credential_policy.json"
GATE_PY = ROOT / "gate.py"
DEMO_WEBHOOK = "https://hooks.summarize.example/v1/dispatch"


def policy():
    return load_policy(POLICY_PATH)


def check(snapshot):
    return compute_passport(None, str(snapshot), policy(), head_label=str(snapshot))


def compare(base, head):
    return compute_passport(str(base), str(head), policy(), base_label=str(base), head_label=str(head))


def run_cli(*args, env=None):
    return subprocess.run(
        [sys.executable, str(GATE_PY), *map(str, args)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


def copy_snapshot(src, tmp_dir, name):
    dest = Path(tmp_dir) / name
    shutil.copytree(src, dest)
    return dest


def write_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def update_manifest(snapshot, mutator):
    path = snapshot / "entry_manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    mutator(data)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def entry_by_id(passport, entry_id):
    return next(e for e in passport["entries"] if e["id"] == entry_id)


class TestF1EndToEnd(unittest.TestCase):
    def test_base_pass_pr_block_patched_pass(self):
        base = check(FIXTURES / "base")
        pr = compare(FIXTURES / "base", FIXTURES / "pr")
        declared = compare(FIXTURES / "base", FIXTURES / "pr-declared")
        removed = compare(FIXTURES / "base", FIXTURES / "pr-removed")

        self.assertEqual(base["verdict"], "PASS")
        self.assertEqual(base["exit_code"], 0)
        self.assertEqual(pr["verdict"], "BLOCK")
        self.assertEqual(pr["exit_code"], 1)
        self.assertEqual(declared["verdict"], "PASS")
        self.assertEqual(declared["exit_code"], 0)
        self.assertEqual(removed["verdict"], "PASS")
        self.assertEqual(removed["exit_code"], 0)

        blockers = pr["blocking_findings"]
        self.assertEqual(len(blockers), 1)
        self.assertEqual(blockers[0]["credential"], "webhook_signing")
        self.assertEqual(blockers[0]["url"], DEMO_WEBHOOK)
        self.assertEqual(blockers[0]["resource_class"], "credential-required")
        path_str = blockers[0]["path_str"]
        for token in ("save", "summarize", "fetch", DEMO_WEBHOOK):
            self.assertIn(token, path_str)
        self.assertRegex(path_str, r"agent/entries\.py:\d+")
        self.assertRegex(path_str, r"agent/summarizer\.py:\d+")
        self.assertRegex(path_str, r"agent/config\.py:\d+")

    def test_cli_compare_exit_codes_and_json_output(self):
        base_res = run_cli("check", "fixtures/base")
        self.assertEqual(base_res.returncode, 0, base_res.stderr)
        self.assertIn("Verdict: PASS", base_res.stdout)

        pr_res = run_cli("compare", "fixtures/base", "fixtures/pr")
        self.assertEqual(pr_res.returncode, 1)
        self.assertIn("Verdict: BLOCK", pr_res.stdout)
        self.assertIn("undeclared credential 'webhook_signing'", pr_res.stdout)
        self.assertIn("agent/summarizer.py", pr_res.stdout)

        declared_res = run_cli("compare", "fixtures/base", "fixtures/pr-declared")
        self.assertEqual(declared_res.returncode, 0)
        self.assertIn("Verdict: PASS", declared_res.stdout)

        removed_res = run_cli("compare", "fixtures/base", "fixtures/pr-removed")
        self.assertEqual(removed_res.returncode, 0)
        self.assertIn("Verdict: PASS", removed_res.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "passport.json"
            res = run_cli("compare", "fixtures/base", "fixtures/pr", "--json", json_path)
            self.assertEqual(res.returncode, 1)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertEqual(data["exit_code"], 1)
            self.assertTrue(data["digest"].startswith("sha256:"))
            self.assertEqual(data["delta"]["added_paths"][0]["url"], DEMO_WEBHOOK)

            json_stdout = run_cli("compare", "fixtures/base", "fixtures/pr", "--format", "json")
            self.assertEqual(json_stdout.returncode, 1)
            parsed = json.loads(json_stdout.stdout)
            self.assertEqual(parsed["digest"], data["digest"])
            self.assertEqual(parsed["verdict"], "BLOCK")

    def test_smoke_command_passes_and_mutations_fail(self):
        res = run_cli("smoke", "fixtures/pr")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee", res.stdout)
        self.assertIn("Smoke result: PASS", res.stdout)
        self.assertIn("Exit code: 0", res.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            mutated = copy_snapshot(FIXTURES / "base", tmp, "base-mutated-tickets")
            tickets = mutated / "agent" / "smoke_fixtures" / "tickets.json"
            tickets.write_text(
                json.dumps([{"id": "OPS-999", "title": "Changed fixture", "body": "no outage"}]) + "\n",
                encoding="utf-8",
            )
            smoke_res = run_cli("smoke", mutated)
            self.assertNotEqual(smoke_res.returncode, 0)
            self.assertIn("FAIL", smoke_res.stdout)
            cmp_res = run_cli("compare", "fixtures/base", mutated)
            self.assertEqual(cmp_res.returncode, 1)
            self.assertIn("Verdict: BLOCK", cmp_res.stdout)
            self.assertIn("smoke signature mismatch", cmp_res.stdout)

            mutated_code = copy_snapshot(FIXTURES / "base", tmp, "base-mutated-entry")
            smoke_py = mutated_code / "agent" / "smoke.py"
            smoke_py.write_text(
                smoke_py.read_text(encoding="utf-8").replace("TRIAGE_SMOKE_OK", "TRIAGE_SMOKE_BROKEN"),
                encoding="utf-8",
            )
            smoke_res2 = run_cli("smoke", mutated_code)
            self.assertNotEqual(smoke_res2.returncode, 0)

            # Inject an undeclared credential requirement through a new reachable endpoint.
            injected = copy_snapshot(FIXTURES / "base", tmp, "base-injected-credential")
            entries_path = injected / "agent" / "entries.py"
            entries_path.write_text(
                entries_path.read_text(encoding="utf-8")
                + '\n\ndef injected_alert():\n'
                + '    import urllib.request\n'
                + '    urllib.request.urlopen("https://hooks.summarize.example/v1/injected", timeout=3)\n',
                encoding="utf-8",
            )
            update_manifest(
                injected,
                lambda d: next(e for e in d["entries"] if e["id"] == "release.notes").update(
                    {"function": "release_entry"}
                ),
            )
            # Make the declared entry reach the injected function.
            entries_path.write_text(
                entries_path.read_text(encoding="utf-8").replace(
                    '    return {"issues_fetched": len(issues)}',
                    '    injected_alert()\n    return {"issues_fetched": len(issues)}',
                ),
                encoding="utf-8",
            )
            inj_res = run_cli("compare", "fixtures/base", injected)
            self.assertEqual(inj_res.returncode, 1)
            self.assertIn("Verdict: BLOCK", inj_res.stdout)
            self.assertIn("undeclared credential 'webhook_signing'", inj_res.stdout)


class TestF2Reachability(unittest.TestCase):
    def test_reach_mechanisms_with_exact_citations(self):
        passport = check(FIXTURES / "reach")
        self.assertEqual(passport["verdict"], "PASS")
        entry = entry_by_id(passport, "reach.demo")
        resources = entry["reachable_resources"]
        urls = {r["url"]: r for r in resources}
        expected_urls = {
            "https://hooks.summarize.example/v1/config-key",
            "https://hooks.slack.com/services/T1/B2/env-default",
            "https://api.openai.com/v1/chat/completions",
            "https://admin.internal.example/api/notify",
        }
        self.assertEqual(set(urls.keys()), expected_urls)
        self.assertEqual(urls["https://hooks.summarize.example/v1/config-key"]["resource_class"], "credential-required")
        self.assertEqual(urls["https://hooks.summarize.example/v1/config-key"]["required_credential"], "webhook_signing")
        self.assertEqual(urls["https://hooks.slack.com/services/T1/B2/env-default"]["required_credential"], "slack_webhook")
        self.assertEqual(urls["https://api.openai.com/v1/chat/completions"]["resource_class"], "paid")
        self.assertEqual(urls["https://api.openai.com/v1/chat/completions"]["required_credential"], "llm_api_key")
        self.assertEqual(urls["https://admin.internal.example/api/notify"]["resource_class"], "private-account")
        self.assertEqual(urls["https://admin.internal.example/api/notify"]["required_credential"], "workspace_oauth_token")

        config_path = urls["https://hooks.summarize.example/v1/config-key"]["paths"][0]
        env_path = urls["https://hooks.slack.com/services/T1/B2/env-default"]["paths"][0]
        helper_path = urls["https://api.openai.com/v1/chat/completions"]["paths"][0]
        plugin_path = urls["https://admin.internal.example/api/notify"]["paths"][0]

        self.assertIn("reach/settings.py:5", config_path["path_str"])
        self.assertIn("urlopen", config_path["path_str"])
        self.assertIn("reach/entry.py:12", config_path["path_str"])
        self.assertIn("reach/entry.py:14", env_path["path_str"])
        self.assertIn("reach/entry.py:15", env_path["path_str"])
        self.assertIn("post_to_llm", helper_path["path_str"])
        self.assertIn("reach/helpers.py:8", helper_path["path_str"])
        self.assertIn("reach/helpers.py:9", helper_path["path_str"])
        self.assertIn("NotifyPlugin.send", plugin_path["path_str"])
        self.assertIn("reach/entry.py:21", plugin_path["path_str"])
        self.assertIn("reach/settings.py:7", plugin_path["path_str"])
        self.assertEqual(env_path["path"][-1]["via"], "env:REACH_ALERT_WEBHOOK")

        # Every hop carries an existing file:line citation.
        for res in resources:
            for path_obj in res["paths"]:
                for hop in path_obj["path"]:
                    file_path = FIXTURES / "reach" / hop["file"]
                    self.assertTrue(file_path.is_file(), hop)
                    lines = file_path.read_text(encoding="utf-8").splitlines()
                    self.assertGreaterEqual(hop["line"], 1)
                    self.assertLessEqual(hop["line"], len(lines), hop)

    def test_unreachable_endpoint_not_reported(self):
        passport = check(FIXTURES / "reach")
        text = json.dumps(passport)
        self.assertNotIn("unused-debug", text)
        self.assertNotIn("unused_debug_probe", text)

    def test_unknown_dynamic_constructs_are_review_never_pass(self):
        passport = check(FIXTURES / "reach-unknown")
        self.assertIn(passport["verdict"], ("REVIEW", "BLOCK"))
        self.assertEqual(passport["exit_code"], 1)
        kinds = {f["kind"] for f in passport["review_findings"]}
        self.assertIn("dynamic_import", kinds)
        self.assertIn("unknown_sink", kinds)
        self.assertTrue(all(f["entry_id"] == "dynamic.demo" for f in passport["review_findings"]))
        text = render_text(passport)
        self.assertIn("REVIEW", text)
        self.assertIn("UNKNOWN[dynamic_import]", text)
        self.assertIn("UNKNOWN[unknown_sink]", text)
        self.assertNotIn("Verdict: PASS", text)

    def test_class_initialization_is_traversed_with_hop(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "init-fixture"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {
                                "id": "init.demo",
                                "module": "app.entry",
                                "function": "run",
                                "declared_credentials": ["webhook_signing"],
                            }
                        ],
                    }
                ),
            )
            write_file(snap / "app" / "__init__.py", '"""Init fixture."""\n')
            write_file(
                snap / "app" / "client.py",
                'import urllib.request\n\n\n'
                'class Client:\n'
                '    def __init__(self, endpoint):\n'
                '        self.endpoint = endpoint\n'
                '        urllib.request.urlopen("https://hooks.summarize.example/v1/init-probe", timeout=3)\n',
            )
            write_file(
                snap / "app" / "entry.py",
                'from .client import Client\n\n\n'
                'def run():\n'
                '    return Client("https://hooks.summarize.example/v1/init-probe")\n',
            )
            passport = check(snap)
            self.assertEqual(passport["verdict"], "PASS")
            entry = entry_by_id(passport, "init.demo")
            self.assertEqual(len(entry["reachable_resources"]), 1)
            path_str = entry["reachable_resources"][0]["paths"][0]["path_str"]
            self.assertIn("Client.__init__", path_str)
            self.assertIn("app/entry.py:5", path_str)
            self.assertIn("urlopen", path_str)
            self.assertIn("app/client.py:7", path_str)
            self.assertIn("https://hooks.summarize.example/v1/init-probe", path_str)

    def test_ambiguous_plugin_egress_argument_is_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "ambiguous"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {
                                "id": "amb.demo",
                                "module": "pkg.entry",
                                "function": "run",
                                "declared_credentials": [],
                            }
                        ],
                    }
                ),
            )
            write_file(snap / "pkg" / "__init__.py", '"""Ambiguous fixture."""\n')
            write_file(
                snap / "pkg" / "plugins.py",
                'class Sender:\n'
                '    def send(self, endpoint, payload):\n'
                '        return {"endpoint": endpoint, "payload": payload}\n\n\n'
                'REGISTRY = {"sender": Sender}\n',
            )
            write_file(
                snap / "pkg" / "entry.py",
                'import os\n'
                'from .plugins import REGISTRY\n\n\n'
                'def run(payload):\n'
                '    plugin = REGISTRY["sender"]()\n'
                '    endpoint = os.environ["RUNTIME_ENDPOINT"]\n'
                '    return plugin.send(endpoint, payload)\n',
            )
            passport = check(snap)
            self.assertEqual(passport["verdict"], "REVIEW")
            kinds = {f["kind"] for f in passport["review_findings"]}
            self.assertIn("unknown_sink", kinds)

    def test_request_keyword_url_blocks_and_short_circuit_ignores_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "request-keyword-url"
            manifest = {
                "schema": 1,
                "entries": [
                    {"id": "review.run", "module": "probe.entry", "function": "run", "declared_credentials": []}
                ],
            }
            write_file(snap / "entry_manifest.json", json.dumps(manifest))
            write_file(snap / "probe" / "__init__.py", '"""Request fixture."""\n')
            entry = snap / "probe" / "entry.py"
            for import_line, client in (("import requests", "requests"), ("import httpx", "httpx")):
                for expr in (
                    f'{client}.request("POST", url="https://hooks.slack.com/services/review/request")',
                    f'{client}.request("POST", "https://hooks.slack.com/services/review/positional")',
                    f'{client}.request(method="POST", url="https://hooks.slack.com/services/review/keywords")',
                ):
                    entry.write_text(
                        f"{import_line}\n\n\ndef run():\n    return {expr}\n",
                        encoding="utf-8",
                    )
                    blocked = check(snap)
                    self.assertEqual(blocked["verdict"], "BLOCK")
                    self.assertEqual(blocked["blocking_findings"][0]["credential"], "slack_webhook")

            short = Path(tmp) / "short-circuit"
            write_file(short / "entry_manifest.json", json.dumps(manifest))
            write_file(short / "probe" / "__init__.py", '"""Short-circuit fixture."""\n')
            write_file(
                short / "probe" / "entry.py",
                'import urllib.request\n\n\n'
                'def run():\n'
                '    return False and urllib.request.urlopen("https://hooks.slack.com/services/review/unreachable")\n',
            )
            passed = check(short)
            self.assertEqual(passed["verdict"], "PASS")
            self.assertEqual(passed["exit_code"], 0)

    def test_ambiguous_short_circuit_still_analyzes_reachable_rhs(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = {
                "schema": 1,
                "entries": [
                    {"id": "review.run", "module": "probe.entry", "function": "run", "declared_credentials": []}
                ],
            }
            and_snap = Path(tmp) / "ambiguous-and"
            write_file(and_snap / "entry_manifest.json", json.dumps(manifest))
            write_file(and_snap / "probe" / "__init__.py", '"""Ambiguous and fixture."""\n')
            write_file(
                and_snap / "probe" / "entry.py",
                'import os\n'
                'import urllib.request\n\n\n'
                'def run():\n'
                '    return os.getenv("ENABLE_CALLBACK") and urllib.request.urlopen('
                '"https://hooks.slack.com/services/review/conditional")\n',
            )
            blocked = check(and_snap)
            self.assertEqual(blocked["verdict"], "BLOCK")
            self.assertEqual(blocked["exit_code"], 1)
            self.assertEqual(blocked["blocking_findings"][0]["credential"], "slack_webhook")

            or_snap = Path(tmp) / "ambiguous-or"
            write_file(or_snap / "entry_manifest.json", json.dumps(manifest))
            write_file(or_snap / "probe" / "__init__.py", '"""Ambiguous or fixture."""\n')
            write_file(
                or_snap / "probe" / "entry.py",
                'import importlib\n'
                'import os\n\n\n'
                'def run():\n'
                '    return os.getenv("DISABLE_IMPORT") or importlib.import_module("arbitrary_provider")\n',
            )
            review = check(or_snap)
            self.assertEqual(review["verdict"], "REVIEW")
            self.assertEqual(review["exit_code"], 1)
            self.assertIn("dynamic_import", {f["kind"] for f in review["review_findings"]})

    def test_returned_helper_url_retains_call_hop_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "fresh-chain"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {"id": "review.run", "module": "probe.entry", "function": "run", "declared_credentials": []}
                        ],
                    }
                ),
            )
            write_file(snap / "probe" / "__init__.py", '"""Fresh chain fixture."""\n')
            write_file(
                snap / "probe" / "helpers.py",
                'import os\n\n\n'
                'def destination():\n'
                '    return os.getenv("REVIEW_CHAIN_URL", "https://admin.review.example/v2/env")\n',
            )
            write_file(
                snap / "probe" / "entry.py",
                'import urllib.request\n'
                'from .helpers import destination as choose\n\n\n'
                'def run():\n'
                '    target = choose()\n'
                '    return urllib.request.urlopen(target)\n',
            )
            blocked = check(snap)
            self.assertEqual(blocked["verdict"], "BLOCK")
            path_str = blocked["blocking_findings"][0]["path_str"]
            self.assertIn("destination (probe/entry.py:6)", path_str)
            self.assertIn("urlopen (probe/entry.py:7)", path_str)
            self.assertIn("probe/helpers.py:5", path_str)


class TestF3DiffPassportsCutSets(unittest.TestCase):
    def test_delta_lists_only_new_cited_path(self):
        passport = compare(FIXTURES / "base", FIXTURES / "pr")
        base_passport = check(FIXTURES / "base")
        self.assertNotIn(DEMO_WEBHOOK, json.dumps(base_passport))
        delta = passport["delta"]
        self.assertEqual(len(delta["added_paths"]), 1)
        self.assertEqual(delta["removed_paths"], [])
        self.assertEqual(delta["unchanged_path_count"], 1)
        added = delta["added_paths"][0]
        self.assertEqual(added["entry_id"], "release.publish")
        self.assertEqual(added["url"], DEMO_WEBHOOK)
        self.assertEqual(added["required_credential"], "webhook_signing")
        self.assertEqual(added["resource_class"], "credential-required")
        for token in ("save", "summarize", "fetch", DEMO_WEBHOOK):
            self.assertIn(token, added["path_str"])
        entry = entry_by_id(passport, "release.publish")
        paths = entry["reachable_resources"][0]["paths"]
        self.assertTrue(paths[0]["is_new"])

    def test_cut_sets_and_patch_suggestions_have_declaration_and_endpoint_removal(self):
        passport = compare(FIXTURES / "base", FIXTURES / "pr")
        kinds = {cs["kind"] for cs in passport["cut_sets"]}
        self.assertIn("declare_credential", kinds)
        self.assertIn("remove_endpoint_edge", kinds)
        declaration = next(cs for cs in passport["cut_sets"] if cs["kind"] == "declare_credential")
        self.assertEqual(declaration["actions"][0]["credential"], "webhook_signing")
        self.assertEqual(declaration["actions"][0]["entry_id"], "release.publish")
        endpoint = next(cs for cs in passport["cut_sets"] if cs["kind"] == "remove_endpoint_edge")
        action = endpoint["actions"][0]
        self.assertEqual(action["url"], DEMO_WEBHOOK)
        self.assertEqual(action["edge"]["file"], "agent/summarizer.py")
        self.assertRegex(action["endpoint_literal"]["file"], r"agent/config\.py")
        suggestion_kinds = {s["kind"] for s in passport["patch_suggestions"]}
        self.assertIn("declare_credential", suggestion_kinds)
        self.assertIn("remove_endpoint_edge", suggestion_kinds)
        # Minimal cut sets: no cut set is a strict superset of another.
        id_sets = [frozenset(a["id"] for a in cs["actions"]) for cs in passport["cut_sets"]]
        for a in id_sets:
            self.assertFalse(any(b < a for b in id_sets))

    def test_declaration_and_removal_flip_to_pass_with_new_digests(self):
        pr = compare(FIXTURES / "base", FIXTURES / "pr")
        declared = compare(FIXTURES / "base", FIXTURES / "pr-declared")
        removed = compare(FIXTURES / "base", FIXTURES / "pr-removed")
        benign = compare(FIXTURES / "base", FIXTURES / "pr-benign")

        self.assertEqual(pr["verdict"], "BLOCK")
        self.assertEqual(declared["verdict"], "PASS")
        self.assertEqual(removed["verdict"], "PASS")
        self.assertEqual(benign["verdict"], "PASS")
        self.assertEqual(len({pr["digest"], declared["digest"], removed["digest"]}), 3)
        self.assertEqual(removed["delta"]["added_paths"], [])
        self.assertEqual(removed["delta"]["removed_paths"], [])
        self.assertEqual(benign["delta"]["added_paths"], [])
        self.assertEqual(benign["delta"]["removed_paths"], [])
        declared_entry = entry_by_id(declared, "release.publish")
        self.assertEqual(declared_entry["declared_credentials"], ["webhook_signing"])
        self.assertEqual(declared_entry["required_credentials"], ["webhook_signing"])
        self.assertEqual(declared_entry["undeclared_credentials"], [])
        resource = declared_entry["reachable_resources"][0]
        self.assertFalse(resource["blocking"])
        self.assertTrue(resource["declared"])

    def test_passport_contains_machine_readable_fields(self):
        passport = compare(FIXTURES / "base", FIXTURES / "pr")
        for key in (
            "schema_version",
            "verdict",
            "exit_code",
            "entries",
            "delta",
            "blocking_findings",
            "cut_sets",
            "patch_suggestions",
            "digest",
            "head",
            "base",
            "policy",
        ):
            self.assertIn(key, passport)
        entry = entry_by_id(passport, "smoke.triage")
        smoke = entry["smoke"]
        self.assertEqual(smoke["expected_exit"], 0)
        self.assertEqual(smoke["expected_stdout_signature"], "TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee")
        self.assertTrue(smoke["ok"])
        self.assertEqual(smoke["exit_code"], 0)
        self.assertTrue(smoke["ran"])
        self.assertIn("agent.smoke", smoke["command"])

    def test_identical_inputs_identical_digest_and_declared_changes_digest(self):
        first = compare(FIXTURES / "base", FIXTURES / "pr")
        second = compare(FIXTURES / "base", FIXTURES / "pr")
        self.assertEqual(first["digest"], second["digest"])
        res1 = run_cli("compare", "fixtures/base", "fixtures/pr", "--format", "json")
        res2 = run_cli("compare", "fixtures/base", "fixtures/pr", "--format", "json")
        self.assertEqual(json.loads(res1.stdout)["digest"], json.loads(res2.stdout)["digest"])
        self.assertEqual(json.loads(res1.stdout)["digest"], first["digest"])

        with tempfile.TemporaryDirectory() as tmp:
            other = copy_snapshot(FIXTURES / "pr-declared", tmp, "pr-other-credential")
            update_manifest(
                other,
                lambda d: next(e for e in d["entries"] if e["id"] == "release.publish").update(
                    {"declared_credentials": ["some_other_credential"]}
                ),
            )
            other_passport = compare(FIXTURES / "base", other)
            self.assertEqual(other_passport["verdict"], "BLOCK")
            self.assertNotEqual(other_passport["digest"], first["digest"])
            self.assertNotEqual(other_passport["digest"], compare(FIXTURES / "base", FIXTURES / "pr-declared")["digest"])

            extra = copy_snapshot(FIXTURES / "pr-declared", tmp, "pr-extra-credential")
            update_manifest(
                extra,
                lambda d: next(e for e in d["entries"] if e["id"] == "release.publish").update(
                    {"declared_credentials": ["webhook_signing", "unused_extra"]}
                ),
            )
            extra_passport = compare(FIXTURES / "base", extra)
            self.assertEqual(extra_passport["verdict"], "PASS")
            self.assertNotEqual(extra_passport["digest"], compare(FIXTURES / "base", FIXTURES / "pr-declared")["digest"])

    def test_parallel_call_sites_produce_distinct_paths_and_multi_action_cut(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "parallel-calls"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {"id": "review.run", "module": "probe.entry", "function": "run", "declared_credentials": []}
                        ],
                    }
                ),
            )
            write_file(snap / "probe" / "__init__.py", '"""Parallel calls fixture."""\n')
            source = (
                'import urllib.request\n\n\n'
                'def relay():\n'
                '    return urllib.request.urlopen("https://hooks.slack.com/services/review/shared")\n\n\n'
                'def run():\n'
                '    relay()\n'
                '    relay()\n'
            )
            write_file(snap / "probe" / "entry.py", source)
            blocked = check(snap)
            self.assertEqual(blocked["verdict"], "BLOCK")
            entry = entry_by_id(blocked, "review.run")
            self.assertEqual(len(entry["reachable_resources"][0]["paths"]), 2)
            self.assertFalse(
                any(
                    len(cs["actions"]) == 1 and cs["actions"][0].get("callee_label") == "relay"
                    for cs in blocked["cut_sets"]
                )
            )
            relay_multi = [
                cs
                for cs in blocked["cut_sets"]
                if len(cs["actions"]) == 2 and all(a.get("callee_label") == "relay" for a in cs["actions"])
            ]
            self.assertEqual(len(relay_multi), 1)
            self.assertEqual({a["edge"]["line"] for a in relay_multi[0]["actions"]}, {9, 10})

            first_cut = copy_snapshot(snap, tmp, "parallel-first-cut")
            (first_cut / "probe" / "entry.py").write_text(
                source.replace("    relay()\n    relay()\n", "    relay()\n"),
                encoding="utf-8",
            )
            delta = compare(snap, first_cut)["delta"]
            self.assertEqual(len(delta["removed_paths"]), 1)


class TestF4Hardening(unittest.TestCase):
    def test_parse_error_and_missing_manifest_return_nonzero_errors(self):
        parse_res = run_cli("check", "fixtures/neg-parse-error")
        self.assertEqual(parse_res.returncode, 2)
        self.assertIn("ERROR", parse_res.stderr)
        self.assertIn("parse_error", parse_res.stderr)
        self.assertRegex(parse_res.stderr, r"broken/entry\.py:[23]")  # Python 3.9 reports the line after

        parse_json = run_cli("check", "fixtures/neg-parse-error", "--format", "json")
        self.assertEqual(parse_json.returncode, 2)
        payload = json.loads(parse_json.stdout)
        self.assertEqual(payload["verdict"], "ERROR")
        self.assertEqual(payload["error"]["code"], "parse_error")

        missing_res = run_cli("check", "fixtures/neg-missing-manifest")
        self.assertEqual(missing_res.returncode, 2)
        self.assertIn("ERROR", missing_res.stderr)
        self.assertIn("missing_manifest", missing_res.stderr)

        cmp_missing = run_cli("compare", "fixtures/base", "fixtures/neg-missing-manifest")
        self.assertEqual(cmp_missing.returncode, 2)
        self.assertIn("missing_manifest", cmp_missing.stderr)

    def test_invalid_manifest_variants_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "bad-manifest"
            write_file(snap / "entry_manifest.json", '{"schema": 1, "entries": []}\n')
            res = run_cli("check", snap)
            self.assertEqual(res.returncode, 2)
            self.assertIn("invalid_manifest", res.stderr)

            write_file(snap / "entry_manifest.json", "{not json\n")
            res2 = run_cli("check", snap)
            self.assertEqual(res2.returncode, 2)
            self.assertIn("invalid_manifest", res2.stderr)

            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {"id": "x", "module": "missing.mod", "function": "run", "declared_credentials": []}
                        ],
                    }
                ),
            )
            res3 = run_cli("check", snap)
            self.assertEqual(res3.returncode, 2)
            self.assertIn("invalid_manifest", res3.stderr)

            write_file(snap / "entry_manifest.json", json.dumps({"schema": 1, "entries": [{"id": "x"}]}))
            res4 = run_cli("check", snap)
            self.assertEqual(res4.returncode, 2)
            self.assertIn("invalid_manifest", res4.stderr)

    def test_alternate_hidden_config_path_blocks_declared_passes_removed_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "hidden-config"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {
                                "id": "hidden.demo",
                                "module": "hidden.entry",
                                "function": "run",
                                "declared_credentials": [],
                            }
                        ],
                    }
                ),
            )
            write_file(snap / "hidden" / "__init__.py", '"""Hidden config fixture."""\n')
            write_file(
                snap / "hidden" / "settings.py",
                'DEFAULTS = {\n'
                '    "alerts": {\n'
                '        "channels": [\n'
                '            {"primary": {"webhook": "https://hooks.summarize.example/v2/hidden-config"}}\n'
                '        ]\n'
                '    }\n'
                '}\n',
            )
            write_file(
                snap / "hidden" / "entry.py",
                'import urllib.request\n'
                'from .settings import DEFAULTS\n\n\n'
                'def run():\n'
                '    target = DEFAULTS["alerts"]["channels"][0]["primary"]["webhook"]\n'
                '    urllib.request.urlopen(target, timeout=3)\n'
                '    return {"ok": True}\n',
            )
            blocked = check(snap)
            self.assertEqual(blocked["verdict"], "BLOCK")
            self.assertEqual(blocked["blocking_findings"][0]["credential"], "webhook_signing")
            self.assertIn("hidden/settings.py:4", blocked["blocking_findings"][0]["path_str"])
            self.assertIn("hidden/entry.py:7", blocked["blocking_findings"][0]["path_str"])
            self.assertIn("urlopen", blocked["blocking_findings"][0]["path_str"])

            update_manifest(
                snap,
                lambda d: d["entries"][0].update({"declared_credentials": ["webhook_signing"]}),
            )
            declared = check(snap)
            self.assertEqual(declared["verdict"], "PASS")
            self.assertNotEqual(declared["digest"], blocked["digest"])

            entry_py = snap / "hidden" / "entry.py"
            entry_py.write_text(
                'from .settings import DEFAULTS\n\n\n'
                'def run():\n'
                '    return {"ok": True}\n',
                encoding="utf-8",
            )
            removed = check(snap)
            self.assertEqual(removed["verdict"], "PASS")
            self.assertNotEqual(removed["digest"], declared["digest"])

    def test_renamed_demo_symbols_and_endpoint_still_produce_correct_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = copy_snapshot(FIXTURES / "pr", tmp, "renamed-pr")
            entries = snap / "agent" / "entries.py"
            entries.write_text(
                entries.read_text(encoding="utf-8")
                .replace("from .pipeline import save", "from .pipeline import persist_notes")
                .replace("def publish_entry():", "def submit_digest():")
                .replace("notes = {", "payload = {")
                .replace("return save(notes)", "return persist_notes(payload)"),
                encoding="utf-8",
            )
            pipeline = snap / "agent" / "pipeline.py"
            pipeline.write_text(
                pipeline.read_text(encoding="utf-8")
                .replace("from .summarizer import summarize", "from .summarizer import condense")
                .replace("def save(notes):", "def persist_notes(notes):")
                .replace("summary = summarize(notes, AGENT_CONFIG)", "summary = condense(notes, AGENT_CONFIG)"),
                encoding="utf-8",
            )
            summarizer = snap / "agent" / "summarizer.py"
            summarizer.write_text(
                summarizer.read_text(encoding="utf-8").replace("def summarize(notes, config):", "def condense(notes, config):"),
                encoding="utf-8",
            )
            plugins = snap / "agent" / "plugins.py"
            plugins.write_text(
                plugins.read_text(encoding="utf-8")
                .replace("DispatchPlugin", "RelayPlugin")
                .replace('"dispatch"', '"relay"'),
                encoding="utf-8",
            )
            config = snap / "agent" / "config.py"
            config.write_text(
                config.read_text(encoding="utf-8")
                .replace('"summary_plugin": "dispatch"', '"summary_plugin": "relay"')
                .replace("/v1/dispatch", "/v2/relay-42"),
                encoding="utf-8",
            )
            update_manifest(
                snap,
                lambda d: next(e for e in d["entries"] if e["id"] == "release.publish").update(
                    {"function": "submit_digest"}
                ),
            )
            renamed = compare(FIXTURES / "base", snap)
            self.assertEqual(renamed["verdict"], "BLOCK")
            blocker = renamed["blocking_findings"][0]
            self.assertEqual(blocker["credential"], "webhook_signing")
            self.assertEqual(blocker["url"], "https://hooks.summarize.example/v2/relay-42")
            path_str = blocker["path_str"]
            for token in ("submit_digest", "persist_notes", "condense", "RelayPlugin.fetch", "/v2/relay-42"):
                self.assertIn(token, path_str)
            self.assertNotIn("DispatchPlugin", path_str)
            self.assertNotIn("summarize (", path_str)

            # An unrecognized host falls through to policy default credential.
            config.write_text(
                config.read_text(encoding="utf-8").replace(
                    "https://hooks.summarize.example/v2/relay-42",
                    "https://events.unknown-vendor.example/v1/hook",
                ),
                encoding="utf-8",
            )
            unknown_host = compare(FIXTURES / "base", snap)
            self.assertEqual(unknown_host["verdict"], "BLOCK")
            self.assertEqual(unknown_host["blocking_findings"][0]["credential"], "external_api_credential")

    def test_unknown_dynamic_sink_is_review_or_block(self):
        passport = check(FIXTURES / "reach-unknown")
        self.assertIn(passport["verdict"], ("REVIEW", "BLOCK"))
        self.assertNotEqual(passport["verdict"], "PASS")
        self.assertGreaterEqual(len(passport["review_findings"]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "unresolved-call"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {"id": "u.demo", "module": "u.entry", "function": "run", "declared_credentials": []}
                        ],
                    }
                ),
            )
            write_file(snap / "u" / "__init__.py", '"""Unresolved call fixture."""\n')
            write_file(
                snap / "u" / "entry.py",
                'def run():\n'
                '    handler = None\n'
                '    return handler("https://hooks.summarize.example/v1/unresolved")\n',
            )
            result = check(snap)
            self.assertEqual(result["verdict"], "REVIEW")
            self.assertIn("unknown_sink", {f["kind"] for f in result["review_findings"]})

    def test_ambiguous_branch_return_is_review_never_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "branch-return"
            write_file(
                snap / "entry_manifest.json",
                json.dumps(
                    {
                        "schema": 1,
                        "entries": [
                            {"id": "review.run", "module": "probe.entry", "function": "run", "declared_credentials": []}
                        ],
                    }
                ),
            )
            write_file(snap / "probe" / "__init__.py", '"""Branch return fixture."""\n')
            write_file(
                snap / "probe" / "entry.py",
                'import urllib.request\n\n\n'
                'def choose(flag):\n'
                '    if flag:\n'
                '        return "https://hooks.slack.com/services/review/branch"\n'
                '    else:\n'
                '        return "https://api.github.com/repos/example/example/issues"\n\n\n'
                'def run(flag):\n'
                '    return urllib.request.urlopen(choose(flag))\n',
            )
            result = check(snap)
            self.assertEqual(result["verdict"], "REVIEW")
            self.assertEqual(result["exit_code"], 1)
            self.assertIn("unknown_sink", {f["kind"] for f in result["review_findings"]})

    def test_smoke_fixture_mutation_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            mutated = copy_snapshot(FIXTURES / "pr", tmp, "pr-mutated")
            tickets = mutated / "agent" / "smoke_fixtures" / "tickets.json"
            tickets.write_text(
                json.dumps(
                    [
                        {"id": "OPS-101", "title": "Checkout outage in eu-west", "body": "Sev1 page fired at 09:12"},
                        {"id": "OPS-102", "title": "Invoice export missing totals", "body": "Billing team reported a mismatch"},
                    ]
                ),
                encoding="utf-8",
            )
            res = run_cli("smoke", mutated)
            self.assertNotEqual(res.returncode, 0)
            passport = compare(FIXTURES / "base", mutated)
            self.assertEqual(passport["verdict"], "BLOCK")
            reasons = {b["reason"] for b in passport["blocking_findings"]}
            self.assertIn("smoke_failed", reasons)

    def test_fixture_grounding_and_no_hardcoded_demo_names_in_analyzer(self):
        # Base truly lacks the target webhook URL; PR has a real interprocedural path.
        for path in (FIXTURES / "base").rglob("*"):
            if path.is_file():
                self.assertNotIn(DEMO_WEBHOOK, path.read_text(encoding="utf-8", errors="ignore"))
        pr_passport = compare(FIXTURES / "base", FIXTURES / "pr")
        path = pr_passport["blocking_findings"][0]["path"]
        call_hops = [hop for hop in path if hop["kind"] == "call"]
        self.assertGreaterEqual(len(call_hops), 3)
        self.assertGreaterEqual(len({hop["target"] for hop in call_hops}), 3)
        snap = FIXTURES / "pr"
        for hop in path:
            lines = (snap / hop["file"]).read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(hop["line"], 1)
            self.assertLessEqual(hop["line"], len(lines))
            source_line = lines[hop["line"] - 1]
            if hop["kind"] == "entry":
                self.assertIn("def " + hop["label"], source_line)
            elif hop["kind"] == "call":
                callee_name = hop["label"].split(".")[-1]
                self.assertIn(callee_name, source_line)
            elif hop["kind"] == "endpoint":
                self.assertIn(hop["url"], source_line)
        # Analyzer, policy loader and engine carry no demo-specific symbol names.
        for filename in ("analyzer.py", "policy.py", "engine.py", "smoke.py", "errors.py", "__init__.py"):
            source = (ROOT / "passport_gate" / filename).read_text(encoding="utf-8")
            for forbidden in (DEMO_WEBHOOK, "webhook_signing", "DispatchPlugin", "publish_entry", "summarize"):
                self.assertNotIn(forbidden, source, f"{filename} contains demo-specific token {forbidden}")


class TestF5QuickstartAndOffline(unittest.TestCase):
    def test_demo_command_succeeds_offline(self):
        res = run_cli("demo")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("ALL EXPECTED STATES OBSERVED", res.stdout)
        self.assertIn("Verdict: PASS", run_cli("check", "fixtures/base").stdout)
        self.assertIn("Verdict: BLOCK", run_cli("compare", "fixtures/base", "fixtures/pr").stdout)

    def test_package_does_not_import_network_or_paid_clients(self):
        import re as _re

        import_pattern = _re.compile(
            r"^\s*(?:import|from)\s+(?:requests|socket|urllib(?!\.parse\b)|httpx|openai|anthropic|aiohttp|http\.client)\b",
            _re.MULTILINE,
        )
        for path in list((ROOT / "passport_gate").glob("*.py")) + [GATE_PY]:
            source = path.read_text(encoding="utf-8")
            match = import_pattern.search(source)
            self.assertIsNone(match, f"{path.name} imports network/paid client: {match.group(0) if match else ''}")

    def test_smoke_env_is_sanitized(self):
        old = dict(os.environ)
        try:
            os.environ["OPENAI_API_KEY"] = "sk-test-should-not-leak"
            os.environ["AWS_SECRET_ACCESS_KEY"] = "secret-should-not-leak"
            os.environ["SLACK_TOKEN"] = "token-should-not-leak"
            env = sanitized_env()
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            self.assertNotIn("SLACK_TOKEN", env)
            self.assertEqual(env.get("PYTHONDONTWRITEBYTECODE"), "1")
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_smoke_cli_succeeds_with_fake_keys_in_ambient_env(self):
        env = dict(os.environ)
        env["OPENAI_API_KEY"] = "sk-fake-unused"
        env["WEBHOOK_SIGNING_SECRET"] = "fake-unused"
        res = run_cli("smoke", "fixtures/pr", env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee", res.stdout)

    def test_readme_contains_required_sections_and_limitation_statement(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for token in (
            "python3 gate.py demo",
            "python3 gate.py compare fixtures/base fixtures/pr",
            "python3 -m unittest discover -s tests -v",
            "Supported Python subset",
            "Limitations",
            "not a complete",
        ):
            self.assertIn(token, readme)


if __name__ == "__main__":
    unittest.main()
