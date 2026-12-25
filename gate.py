#!/usr/bin/env python3
"""Command line entry point for AgentRelease Passport."""
import argparse
import ast
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from passport_gate.analyzer import SKIP_DIRS  # noqa: E402
from passport_gate.engine import compute_passport, render_text  # noqa: E402
from passport_gate.errors import GateError  # noqa: E402
from passport_gate.policy import load_policy  # noqa: E402
from passport_gate.report import render_markdown  # noqa: E402
from passport_gate.repair import repair  # noqa: E402
from passport_gate.smoke import run_smoke  # noqa: E402

DEFAULT_POLICY = ROOT / "policy" / "credential_policy.json"


def _emit_error(exc, args):
    payload = exc.to_dict()
    if getattr(args, "json", None):
        Path(args.json).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if getattr(args, "format", "text") == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"ERROR [{exc.code}]: {exc.message}", file=sys.stderr)
        if exc.details:
            print(f"  details: {json.dumps(exc.details, sort_keys=True)}", file=sys.stderr)
    return 2


def _run_passport(args, base_dir, head_dir, base_label=None, head_label=None):
    policy = load_policy(args.policy)
    passport = compute_passport(
        base_dir,
        head_dir,
        policy,
        base_label=base_label,
        head_label=head_label,
        run_smoke_tests=not getattr(args, "no_smoke", False),
    )
    if getattr(args, "json", None):
        Path(args.json).write_text(json.dumps(passport, indent=2) + "\n", encoding="utf-8")
    if getattr(args, "format", "text") == "json":
        print(json.dumps(passport, indent=2))
    elif getattr(args, "format", "text") == "markdown":
        print(render_markdown(passport, base_dir, head_dir))
    else:
        print(render_text(passport))
        if getattr(args, "json", None):
            print(f"\nMachine JSON written to {args.json}")
    return passport["exit_code"]


def cmd_compare(args):
    return _run_passport(args, args.base, args.head, base_label=args.base, head_label=args.head)


def cmd_check(args):
    return _run_passport(args, None, args.snapshot, head_label=args.snapshot)


ENTRY_NAMES = {"main", "run", "handler", "lambda_handler", "handle", "agent", "chat", "webhook"}
ENTRY_DECORATORS = {"command", "delete", "event", "function_tool", "get", "patch", "post", "put", "route", "task", "tool"}


def _find_entries(root):
    """Functions that look like places an agent is started from."""
    found = []
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        if any(p.startswith(".") or p in SKIP_DIRS or p in ("tests", "test") for p in parts) or parts[-1].startswith("test_"):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        for node in tree.body:
            if module and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                marks = [d.func if isinstance(d, ast.Call) else d for d in node.decorator_list]
                names = {getattr(m, "attr", getattr(m, "id", "")) for m in marks}
                if node.name in ENTRY_NAMES or names & ENTRY_DECORATORS:
                    found.append(f"{module}:{node.name}")
    return found


def cmd_init(args):
    root = Path(args.snapshot)
    target = root / "entry_manifest.json"
    if target.exists():
        raise GateError("manifest_exists", f"{target} already exists, so nothing was changed")
    entries = args.entry or _find_entries(root)
    if not entries or not all(":" in e for e in entries):
        raise GateError("no_entries", "Name the functions your agent starts from, for example: --entry agent.app:run")
    rows = [e.rsplit(":", 1) for e in entries]
    manifest = {"schema": 1, "entries": [
        {"id": f"{m}.{f}", "module": m, "function": f, "declared_credentials": []} for m, f in rows]}
    target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {target} with {len(rows)} entry point(s):")
    for module, function in rows:
        print(f"  {module}:{function}")
    print("Check this list, then run: python3 gate.py check " + str(root))
    return 0


def cmd_branches(args):
    from passport_gate.branches import check_branches

    rows = check_branches(args.repo, args.base, load_policy(args.policy), args.branch, args.path)
    words = {"PASS": "Cleared", "REVIEW": "Needs a person", "BLOCK": "Stopped", "ERROR": "Cannot check"}
    width = max(len(name) for name, _, _ in rows)
    for name, verdict, reason in rows:
        print(f"{name:<{width}}  {words[verdict]:<14}  {reason}".rstrip())
    verdicts = {verdict for _, verdict, _ in rows}
    return 2 if "ERROR" in verdicts else 0 if verdicts == {"PASS"} else 1


def cmd_smoke(args):
    try:
        policy = load_policy(args.policy)
        from passport_gate.engine import build_snapshot_result

        result = build_snapshot_result(args.snapshot, policy, run_smoke_tests=False)
        candidates = [e for e in result["entries"] if e.get("smoke")]
        if args.entry:
            candidates = [e for e in candidates if e["id"] == args.entry]
        if not candidates:
            raise GateError("no_smoke_entry", f"No entry with a smoke block found in {args.snapshot}")
        entry_obj = candidates[0]
        # Re-read raw manifest entry for the smoke command template.
        raw_manifest = json.loads((Path(args.snapshot) / "entry_manifest.json").read_text(encoding="utf-8"))
        raw_entry = next(e for e in raw_manifest["entries"] if e["id"] == entry_obj["id"])
        smoke_result = run_smoke(args.snapshot, raw_entry)
        if args.json:
            Path(args.json).write_text(json.dumps(smoke_result, indent=2) + "\n", encoding="utf-8")
        if args.format == "json":
            print(json.dumps(smoke_result, indent=2))
        else:
            print(f"Smoke entry: {smoke_result['entry_id']}")
            print(f"Command: {' '.join(smoke_result['command'])}")
            print(f"Exit code: {smoke_result['exit_code']} (expected {smoke_result['expected_exit']})")
            print(f"Stdout signature: {smoke_result['stdout_signature']!r}")
            print(f"Expected signature: {smoke_result['expected_stdout_signature']!r}")
            if smoke_result["ok"]:
                print("Smoke result: PASS")
            else:
                print(f"Smoke result: FAIL ({smoke_result['failure_reason']})")
        return 0 if smoke_result["ok"] else 1
    except GateError as exc:
        return _emit_error(exc, args)


def cmd_repair(args):
    from ai_client import model_client  # only this command uses the network

    ask = model_client(args.model)
    record = {"model": ask.model, **repair(None if args.base == "none" else args.base, args.head, load_policy(args.policy), ask)}
    if args.json:
        Path(args.json).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    if args.format == "json":
        print(json.dumps(record, indent=2))
    else:
        print(f"Before: {record['before']}   Model: {record['model']}")
        for number, attempt in enumerate(record["attempts"], 1):
            result = attempt["result"]
            print(f"\nAttempt {number}: {'ACCEPTED' if result['accepted'] else 'REJECTED'} (gate says {result['verdict']})")
            print(f"  AI: {attempt['explanation']}")
            for reason in result["reasons"]:
                print(f"  Gate: {reason}")
            for edit in attempt["edits"]:
                print(f"  Edit {edit['file']}\n    - {edit['find']!r}\n    + {edit['replace']!r}")
        print("\nNothing was changed on disk. A person reviews and applies the fix.")
    return 0 if record["accepted"] else 1


def cmd_demo(args):
    """Run the documented offline demo path end to end."""
    fixtures = ROOT / "fixtures"
    policy = load_policy(args.policy)
    stages = [
        ("1. Base snapshot (expected PASS)", None, fixtures / "base", "PASS"),
        ("2. PR snapshot vs base (expected BLOCK with new cited path)", fixtures / "base", fixtures / "pr", "BLOCK"),
        ("3. PR with declared credential vs base (expected PASS, new digest)", fixtures / "base", fixtures / "pr-declared", "PASS"),
        ("4. PR with endpoint edge removed vs base (expected PASS, new digest)", fixtures / "base", fixtures / "pr-removed", "PASS"),
        ("5. Benign PR vs base (expected PASS with empty delta)", fixtures / "base", fixtures / "pr-benign", "PASS"),
    ]
    digests = {}
    ok = True
    print("=== AgentRelease Passport offline demo path ===")
    for title, base_dir, head_dir, expected in stages:
        passport = compute_passport(
            str(base_dir) if base_dir else None,
            str(head_dir),
            policy,
            base_label=str(base_dir.relative_to(ROOT)) if base_dir else None,
            head_label=str(head_dir.relative_to(ROOT)),
        )
        status = "OK" if passport["verdict"] == expected else "UNEXPECTED"
        if status != "OK":
            ok = False
        print(f"\n=== {title} ===")
        print(f"[{status}] verdict={passport['verdict']} digest={passport['digest']}")
        digests[head_dir.name] = passport["digest"]
        if head_dir.name == "pr":
            for entry in passport["entries"]:
                if entry["id"] == "release.publish":
                    for res in entry["reachable_resources"]:
                        if res["blocking"]:
                            print(f"blocking resource: {res['url']} credential={res['required_credential']}")
                            for path in res["paths"]:
                                print(f"path: {path['path_str']}")
            for cs in passport["cut_sets"]:
                print(f"cut set {cs['id']}: [{cs['kind']}] {cs['description']}")
        elif head_dir.name == "pr-declared":
            print("delta: +%d added, -%d removed, %d unchanged" % (
                len(passport["delta"]["added_paths"]),
                len(passport["delta"]["removed_paths"]),
                passport["delta"]["unchanged_path_count"],
            ))
        elif head_dir.name in ("pr-removed", "pr-benign"):
            print("delta: empty (0 added, 0 removed, %d unchanged)" % passport["delta"]["unchanged_path_count"])
    if digests["pr"] == digests["pr-declared"] or digests["pr"] == digests["pr-removed"] or digests["pr-declared"] == digests["pr-removed"]:
        ok = False
        print("\n[UNEXPECTED] digests should differ across PR, declared, and removed snapshots")
    else:
        print("\n[OK] PR, declared, and removed snapshots have distinct deterministic digests")

    print("\n=== 6. Credential-free smoke command on PR (expected PASS, exit 0) ===")
    raw_manifest = json.loads((fixtures / "pr" / "entry_manifest.json").read_text(encoding="utf-8"))
    smoke_entry = next(e for e in raw_manifest["entries"] if e.get("smoke"))
    smoke_result = run_smoke(fixtures / "pr", smoke_entry)
    print(f"command: {' '.join(smoke_result['command'])}")
    print(f"stdout: {smoke_result['stdout']}")
    print(f"exit code: {smoke_result['exit_code']} -> {'PASS' if smoke_result['ok'] else 'FAIL'}")
    if not smoke_result["ok"]:
        ok = False

    print("\n=== 7. Mutated smoke fixture (expected FAIL, nonzero) ===")
    with tempfile.TemporaryDirectory(prefix="agentrelease-smoke-") as tmp:
        tmp_path = Path(tmp) / "snapshot"
        import shutil
        shutil.copytree(fixtures / "pr", tmp_path)
        tickets_path = tmp_path / "agent" / "smoke_fixtures" / "tickets.json"
        tickets_path.write_text(
            '[{"id": "OPS-999", "title": "Mutated fixture ticket", "body": "changed input"}]\n',
            encoding="utf-8",
        )
        mutated = run_smoke(tmp_path, smoke_entry)
        print(f"mutated stdout: {mutated['stdout']}")
        print(f"mutated result: {'FAIL' if not mutated['ok'] else 'UNEXPECTED PASS'} ({mutated['failure_reason']})")
        if mutated["ok"]:
            ok = False

    print("\n=== 8. Negative dynamic fixture (expected REVIEW/BLOCK, never PASS) ===")
    neg = compute_passport(None, str(fixtures / "reach-unknown"), policy, head_label="fixtures/reach-unknown")
    print(f"verdict: {neg['verdict']} (exit {neg['exit_code']})")
    for finding in neg["review_findings"]:
        print(f"review: [{finding['kind']}] {finding['detail']} at {finding['file']}:{finding['line']}")
    if neg["verdict"] == "PASS":
        ok = False

    print("\n=== 9. Negative parse-error fixture (expected ERROR, exit 2) ===")
    try:
        compute_passport(None, str(fixtures / "neg-parse-error"), policy, head_label="fixtures/neg-parse-error")
        print("UNEXPECTED: parse error did not raise")
        ok = False
    except GateError as exc:
        print(f"ERROR [{exc.code}]: {exc.message} (exit 2)")
    print("\nDemo path result:", "ALL EXPECTED STATES OBSERVED" if ok else "UNEXPECTED RESULT")
    return 0 if ok else 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="gate.py",
        description="AgentRelease Passport: diff-scoped runpath gate for autonomous agent releases.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(sp):
        sp.add_argument("--policy", default=str(DEFAULT_POLICY), help="Path to credential policy JSON")
        sp.add_argument("--json", help="Write machine-readable passport JSON to this path")
        sp.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Stdout format")

    p_cmp = sub.add_parser("compare", help="Compare a base snapshot against a head snapshot")
    p_cmp.add_argument("base", help="Base snapshot directory")
    p_cmp.add_argument("head", help="Head/PR snapshot directory")
    add_common(p_cmp)
    p_cmp.add_argument("--no-smoke", action="store_true", help="Skip declared smoke commands")
    p_cmp.set_defaults(func=cmd_compare)

    p_chk = sub.add_parser("check", help="Analyze one snapshot (no base diff)")
    p_chk.add_argument("snapshot", help="Snapshot directory")
    add_common(p_chk)
    p_chk.add_argument("--no-smoke", action="store_true", help="Skip declared smoke commands")
    p_chk.set_defaults(func=cmd_check)

    p_ini = sub.add_parser("init", help="Write a first entry_manifest.json for your own project")
    p_ini.add_argument("snapshot", help="Project directory")
    p_ini.add_argument("--entry", action="append", help="module:function your agent starts from (repeatable)")
    p_ini.set_defaults(func=cmd_init)

    p_bra = sub.add_parser("branches", help="Check parallel branches one by one, then all merged together")
    p_bra.add_argument("repo", help="Path to a git repository")
    p_bra.add_argument("--base", default="main", help="Branch they will be merged into")
    p_bra.add_argument("--branch", action="append", help="Check only this branch (repeatable)")
    p_bra.add_argument("--path", default=".", help="Folder in the repository that holds entry_manifest.json")
    p_bra.add_argument("--policy", default=str(DEFAULT_POLICY))
    p_bra.set_defaults(func=cmd_branches)

    p_smk = sub.add_parser("smoke", help="Run a declared credential-free smoke entry")
    p_smk.add_argument("snapshot", help="Snapshot directory")
    p_smk.add_argument("--entry", help="Entry id (defaults to first entry with a smoke block)")
    p_smk.add_argument("--policy", default=str(DEFAULT_POLICY), help="Path to credential policy JSON")
    p_smk.add_argument("--json", help="Write smoke result JSON to this path")
    p_smk.add_argument("--format", choices=["text", "json"], default="text")
    p_smk.set_defaults(func=cmd_smoke)

    p_fix = sub.add_parser("repair", help="Ask an AI model for a fix and let the gate check it")
    p_fix.add_argument("base", help="Base snapshot directory, or none")
    p_fix.add_argument("head", help="Head/PR snapshot directory")
    p_fix.add_argument("--model", help="Model name (defaults to AI_MODEL)")
    add_common(p_fix)
    p_fix.set_defaults(func=cmd_repair)

    p_demo = sub.add_parser("demo", help="Run the full offline demo path over the bundled fixtures")
    p_demo.add_argument("--policy", default=str(DEFAULT_POLICY), help="Path to credential policy JSON")
    p_demo.set_defaults(func=cmd_demo)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except GateError as exc:
        return _emit_error(exc, args)


if __name__ == "__main__":
    sys.exit(main())
