"""Passport construction: diffing, cut sets, suggestions, digests, rendering."""
import copy
import hashlib
import json
from pathlib import Path

from . import __version__
from .analyzer import Analyzer
from .errors import GateError
from .smoke import run_smoke

SKIP_DIRS = {"__pycache__", ".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}


def snapshot_fingerprint(snapshot_dir):
    root = Path(snapshot_dir)
    digest = hashlib.sha256()
    entries = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part.startswith(".") or part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix == ".pyc":
            continue
        entries.append((rel.as_posix(), path))
    entries.sort()
    for rel_str, path in entries:
        digest.update(rel_str.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return "sha256:" + digest.hexdigest()


def _json_safe(value):
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def build_snapshot_result(snapshot_dir, policy, run_smoke_tests=True):
    analyzer = Analyzer(snapshot_dir, policy)
    analyzed = analyzer.analyze()
    fingerprint = snapshot_fingerprint(snapshot_dir)
    entries = []
    endpoint_index = {}
    for entry_res in analyzed:
        entry = entry_res["entry"]
        smoke_res = None
        if entry.get("smoke") and run_smoke_tests:
            smoke_res = run_smoke(snapshot_dir, entry)
        entry_passport = _build_entry_passport(entry_res, smoke_res, run_smoke_tests)
        entries.append(entry_passport)
        for ep in entry_res["endpoints"]:
            key = f"{entry['id']}|{ep['path_key']}"
            endpoint_index[key] = dict(ep, entry_id=entry["id"])
    overall = _overall_verdict(entries)
    result = {
        "snapshot_dir": str(snapshot_dir),
        "fingerprint": fingerprint,
        "entries": entries,
        "endpoint_index": endpoint_index,
        "verdict": overall,
        "exit_code": 0 if overall == "PASS" else 1,
    }
    return result


def _build_entry_passport(entry_res, smoke_res, run_smoke_tests):
    entry = entry_res["entry"]
    declared = sorted(set(entry.get("declared_credentials", [])))
    declared_set = set(declared)
    endpoints = entry_res["endpoints"]
    unknowns = entry_res["unknowns"]

    resource_map = {}
    blockers = []
    for ep in endpoints:
        cred = ep["required_credential"]
        blocking = cred is not None and cred not in declared_set
        rkey = (ep["url"], ep["resource_class"], cred, ep["rule_id"])
        res = resource_map.get(rkey)
        if res is None:
            res = {
                "url": ep["url"],
                "resource_class": ep["resource_class"],
                "required_credential": cred,
                "rule_id": ep["rule_id"],
                "declared": (cred is None) or (cred in declared_set),
                "blocking": False,
                "paths": [],
            }
            resource_map[rkey] = res
        res["blocking"] = res["blocking"] or blocking
        res["paths"].append(
            {
                "path": copy.deepcopy(ep["path"]),
                "path_str": ep["path_str"],
                "path_key": ep["path_key"],
                "is_new": False,
            }
        )
        if blocking:
            blockers.append(
                {
                    "entry_id": entry["id"],
                    "reason": "undeclared_credential",
                    "credential": cred,
                    "url": ep["url"],
                    "resource_class": ep["resource_class"],
                    "path_str": ep["path_str"],
                    "path_key": ep["path_key"],
                    "path": copy.deepcopy(ep["path"]),
                }
            )
    resources = sorted(
        resource_map.values(),
        key=lambda r: (r["url"], r["resource_class"], r["required_credential"] or ""),
    )
    for res in resources:
        res["paths"].sort(key=lambda p: (p["path_str"], p["path_key"]))

    required = sorted({ep["required_credential"] for ep in endpoints if ep["required_credential"]})
    undeclared = sorted(set(required) - declared_set)

    unknown_list = []
    for unk in unknowns:
        unknown_list.append(
            {
                "kind": unk["kind"],
                "detail": unk["detail"],
                "file": unk["file"],
                "line": unk["line"],
                "path": copy.deepcopy(unk["path"]),
                "path_str": unk["path_str"],
                "path_key": unk["path_key"],
            }
        )
    unknown_list.sort(key=lambda u: (u["file"], u["line"], u["kind"], u["detail"]))

    smoke_obj = None
    smoke_failed = False
    if entry.get("smoke"):
        if smoke_res is not None:
            smoke_obj = {
                "entry_id": smoke_res["entry_id"],
                "command": smoke_res["command"],
                "expected_exit": smoke_res["expected_exit"],
                "expected_stdout_signature": smoke_res["expected_stdout_signature"],
                "ran": smoke_res["ran"],
                "ok": smoke_res["ok"],
                "exit_code": smoke_res["exit_code"],
                "stdout_signature": smoke_res["stdout_signature"],
                "stdout": smoke_res["stdout"],
                "stderr": smoke_res["stderr"],
                "error": smoke_res["error"],
                "failure_reason": smoke_res["failure_reason"],
            }
            if not smoke_res["ok"]:
                smoke_failed = True
                blockers.append(
                    {
                        "entry_id": entry["id"],
                        "reason": "smoke_failed",
                        "detail": smoke_res["failure_reason"],
                        "error": smoke_res["error"],
                        "path_str": f"smoke command {smoke_res['command']}",
                    }
                )
        else:
            smoke_obj = {
                "entry_id": entry["id"],
                "command": list(entry["smoke"]["command"]),
                "expected_exit": entry["smoke"]["expected_exit"],
                "expected_stdout_signature": entry["smoke"]["expected_stdout_signature"],
                "ran": False,
                "ok": None,
                "exit_code": None,
                "stdout_signature": None,
                "stdout": "",
                "stderr": "",
                "error": None,
                "failure_reason": "smoke test skipped by --no-smoke" if not run_smoke_tests else None,
            }

    if blockers:
        verdict = "BLOCK"
        exit_code = 1
    elif unknown_list:
        verdict = "REVIEW"
        exit_code = 1
    else:
        verdict = "PASS"
        exit_code = 0

    return {
        "id": entry["id"],
        "description": entry.get("description", ""),
        "source": entry_res["source"],
        "declared_credentials": declared,
        "required_credentials": required,
        "undeclared_credentials": undeclared,
        "reachable_resources": resources,
        "unknown_findings": unknown_list,
        "smoke": smoke_obj,
        "verdict": verdict,
        "exit_code": exit_code,
        "blockers": blockers,
    }


def _overall_verdict(entries):
    verdicts = [e["verdict"] for e in entries]
    if "BLOCK" in verdicts:
        return "BLOCK"
    if "REVIEW" in verdicts:
        return "REVIEW"
    return "PASS"


def _entry_has_verdict(entries, verdict):
    return any(e["verdict"] == verdict for e in entries)


def _by_route(endpoint_index):
    """Key each path by what it passes through, not by line numbers, so moved code is not a new route."""
    routes = {}
    ordered = sorted(endpoint_index.values(), key=lambda ep: [hop["line"] for hop in ep["path"]])
    for ep in ordered:
        hops = " > ".join(f"{hop['target']}@{hop['file']}" for hop in ep["path"])
        key = f"{ep['entry_id']}|{hops}"
        count = 1
        while f"{key}#{count}" in routes:
            count += 1
        routes[f"{key}#{count}"] = ep
    return routes


def _compute_delta(base_result, head_result):
    if base_result is None:
        return {
            "added_paths": [],
            "removed_paths": [],
            "unchanged_path_count": 0,
            "base_endpoint_path_count": 0,
            "head_endpoint_path_count": len(head_result["endpoint_index"]),
            "note": "single-snapshot check; no base comparison",
        }
    base_map = _by_route(base_result["endpoint_index"])
    head_map = _by_route(head_result["endpoint_index"])
    added_keys = sorted(set(head_map) - set(base_map))
    removed_keys = sorted(set(base_map) - set(head_map))
    unchanged_keys = sorted(set(head_map) & set(base_map))

    def path_record(ep):
        return {
            "entry_id": ep["entry_id"],
            "url": ep["url"],
            "resource_class": ep["resource_class"],
            "required_credential": ep["required_credential"],
            "rule_id": ep["rule_id"],
            "path_key": ep["path_key"],
            "path_str": ep["path_str"],
            "path": copy.deepcopy(ep["path"]),
        }

    added = [path_record(head_map[k]) for k in added_keys]
    removed = [path_record(base_map[k]) for k in removed_keys]
    added_pkeys = {f"{ep['entry_id']}|{ep['path_key']}" for ep in added}
    for entry in head_result["entries"]:
        for res in entry["reachable_resources"]:
            for path in res["paths"]:
                key = f"{entry['id']}|{path['path_key']}"
                path["is_new"] = key in added_pkeys
    return {
        "added_paths": added,
        "removed_paths": removed,
        "unchanged_path_count": len(unchanged_keys),
        "base_endpoint_path_count": len(base_map),
        "head_endpoint_path_count": len(head_map),
    }


def _edge_action_for_hop(entry_id, hop):
    if hop["kind"] == "endpoint":
        callsite = hop.get("callsite") or {"file": hop["file"], "line": hop["line"]}
        return {
            "id": f"endpoint:{entry_id}:{hop['target']}@{callsite['file']}:{callsite['line']}",
            "op": "remove_endpoint_edge",
            "entry_id": entry_id,
            "url": hop["url"],
            "resource_class": hop.get("resource_class"),
            "edge": {"file": callsite["file"], "line": callsite["line"], "kind": "egress_call"},
            "endpoint_literal": {"file": hop["file"], "line": hop["line"]},
            "description": (
                f"Remove or guard the egress call to {hop['url']} at "
                f"{callsite['file']}:{callsite['line']} (endpoint literal at {hop['file']}:{hop['line']})"
            ),
        }
    if hop["kind"] == "call":
        return {
            "id": f"call:{hop['target']}@{hop['file']}:{hop['line']}",
            "op": "remove_call_edge",
            "entry_id": entry_id,
            "callee": hop["target"],
            "callee_label": hop["label"],
            "callee_def": {"file": hop.get("callee_file"), "line": hop.get("callee_line")},
            "edge": {"file": hop["file"], "line": hop["line"], "kind": "call_site"},
            "description": f"Remove or guard the call to {hop['label']} at {hop['file']}:{hop['line']}",
        }
    return None


def _declare_action(entry_id, credential):
    return {
        "id": f"declare:{entry_id}:{credential}",
        "op": "declare_credential",
        "entry_id": entry_id,
        "credential": credential,
        "manifest_edit": {
            "file": "entry_manifest.json",
            "entry_id": entry_id,
            "add_declared_credential": credential,
        },
        "description": (
            f"Declare credential '{credential}' for entry '{entry_id}' in entry_manifest.json"
        ),
    }


def _minimal_cut_sets(blocking_findings):
    endpoint_blockers = [b for b in blocking_findings if b.get("reason") == "undeclared_credential"]
    if not endpoint_blockers:
        return []
    path_candidates = []
    action_index = {}
    for blocker in endpoint_blockers:
        entry_id = blocker["entry_id"]
        credential = blocker["credential"]
        candidates = []
        decl = _declare_action(entry_id, credential)
        action_index[decl["id"]] = decl
        candidates.append(decl)
        for hop in blocker.get("path", [])[1:]:
            action = _edge_action_for_hop(entry_id, hop)
            if action is not None:
                action_index[action["id"]] = action
                candidates.append(action)
        # Deduplicate candidates by id while preserving order.
        seen = set()
        unique = []
        for action in candidates:
            if action["id"] not in seen:
                seen.add(action["id"])
                unique.append(action)
        path_candidates.append(unique)

    results = set()
    max_results = 200
    max_depth = 6

    def search(remaining_indices, chosen):
        if len(results) >= max_results:
            return
        if not remaining_indices:
            results.add(frozenset(chosen))
            return
        if len(chosen) >= max_depth:
            return
        pivot = min(remaining_indices, key=lambda idx: len(path_candidates[idx]))
        candidate_ids = []
        seen_c = set()
        for action in path_candidates[pivot]:
            if action["id"] not in seen_c:
                seen_c.add(action["id"])
                candidate_ids.append(action["id"])
        for aid in candidate_ids:
            new_chosen = chosen + [aid]
            new_remaining = [
                idx for idx in remaining_indices
                if not any(a["id"] == aid for a in path_candidates[idx])
            ]
            search(new_remaining, new_chosen)

    search(list(range(len(path_candidates))), [])
    # Keep inclusion-minimal sets only.
    minimal = []
    sorted_sets = sorted(results, key=lambda s: (len(s), sorted(s)))
    for candidate in sorted_sets:
        if any(existing < candidate for existing in minimal):
            continue
        minimal.append(candidate)

    def op_priority(op):
        return {"declare_credential": 0, "remove_endpoint_edge": 1, "remove_call_edge": 2}.get(op, 3)

    cut_sets = []
    for chosen_set in minimal:
        actions = sorted(
            (action_index[aid] for aid in chosen_set),
            key=lambda a: (op_priority(a["op"]), a["id"]),
        )
        kind = actions[0]["op"] if len(actions) == 1 else "multi_action"
        resolves = sorted(
            {
                endpoint_blockers[i]["path_key"]
                for i, cands in enumerate(path_candidates)
                if any(c["id"] in {a["id"] for a in actions} for c in cands)
            }
        )
        cut_sets.append(
            {
                "kind": kind,
                "actions": actions,
                "description": "; ".join(a["description"] for a in actions),
                "resolves": resolves,
                "size": len(actions),
            }
        )
    cut_sets.sort(
        key=lambda cs: (
            cs["size"],
            min(op_priority(a["op"]) for a in cs["actions"]),
            [a["id"] for a in cs["actions"]],
        )
    )
    for index, cs in enumerate(cut_sets, start=1):
        cs["id"] = f"cut-{index}"
    return cut_sets


def _build_patch_suggestions(cut_sets, blocking_findings, review_findings):
    suggestions = []
    for cs in cut_sets:
        suggestions.append(
            {
                "kind": cs["kind"],
                "cut_set_id": cs["id"],
                "description": cs["description"],
                "actions": cs["actions"],
                "resolves": cs["resolves"],
            }
        )
    has_smoke_failure = any(b.get("reason") == "smoke_failed" for b in blocking_findings)
    for blocker in blocking_findings:
        if blocker.get("reason") == "smoke_failed":
            entry_id = blocker["entry_id"]
            suggestions.append(
                {
                    "kind": "fix_smoke",
                    "description": (
                        f"Restore the smoke fixture or entry '{entry_id}' so its command exits with the "
                        f"expected code and stdout signature ({blocker.get('detail')})"
                    ),
                    "actions": [
                        {
                            "id": f"smoke:{entry_id}",
                            "op": "fix_smoke",
                            "entry_id": entry_id,
                            "detail": blocker.get("detail"),
                        }
                    ],
                    "resolves": [blocker.get("path_str", "")],
                }
            )
    for finding in review_findings:
        suggestions.append(
            {
                "kind": "resolve_unknown",
                "description": (
                    f"Replace or guard the reachable {finding['kind']} at {finding['file']}:{finding['line']} "
                    f"so it becomes statically resolvable ({finding['detail']})"
                ),
                "actions": [
                    {
                        "id": f"unknown:{finding['entry_id']}:{finding['file']}:{finding['line']}:{finding['kind']}",
                        "op": "resolve_unknown",
                        "entry_id": finding["entry_id"],
                        "file": finding["file"],
                        "line": finding["line"],
                        "kind": finding["kind"],
                    }
                ],
                "resolves": [finding["path_key"]],
            }
        )
    return suggestions


def _digest_payload(passport):
    entries = copy.deepcopy(passport["entries"])
    for entry in entries:
        entry.pop("blockers", None)
        smoke = entry.get("smoke")
        if isinstance(smoke, dict):
            smoke.pop("stderr", None)
            smoke.pop("failure_reason", None)
    payload = {
        "schema_version": passport["schema_version"],
        "policy_sha256": passport["policy"]["sha256"],
        "base": (
            {"fingerprint": passport["base"]["fingerprint"], "verdict": passport["base"]["verdict"]}
            if passport["base"]
            else None
        ),
        "head": {
            "fingerprint": passport["head"]["fingerprint"],
            "verdict": passport["head"]["verdict"],
        },
        "verdict": passport["verdict"],
        "exit_code": passport["exit_code"],
        "entries": entries,
        "delta": passport["delta"],
        "blocking_findings": passport["blocking_findings"],
        "review_findings": passport["review_findings"],
        "cut_sets": passport["cut_sets"],
        "patch_suggestions": passport["patch_suggestions"],
    }
    return payload


def compute_passport(base_dir, head_dir, policy, base_label=None, head_label=None, run_smoke_tests=True):
    head_result = build_snapshot_result(head_dir, policy, run_smoke_tests=run_smoke_tests)
    base_result = None
    if base_dir is not None:
        base_result = build_snapshot_result(base_dir, policy, run_smoke_tests=run_smoke_tests)
    delta = _compute_delta(base_result, head_result)

    entries = [copy.deepcopy(e) for e in head_result["entries"]]
    blocking_findings = []
    review_findings = []
    for entry in entries:
        for blocker in entry.get("blockers", []):
            blocking_findings.append(copy.deepcopy(blocker))
        for unk in entry["unknown_findings"]:
            review_findings.append(
                {
                    "entry_id": entry["id"],
                    "kind": unk["kind"],
                    "detail": unk["detail"],
                    "file": unk["file"],
                    "line": unk["line"],
                    "path_str": unk["path_str"],
                    "path_key": unk["path_key"],
                    "path": copy.deepcopy(unk["path"]),
                }
            )
    blocking_findings.sort(key=lambda b: (b["entry_id"], b.get("reason", ""), b.get("credential", ""), b.get("path_str", "")))
    review_findings.sort(key=lambda r: (r["entry_id"], r["file"], r["line"], r["kind"], r["detail"]))

    cut_sets = _minimal_cut_sets(blocking_findings)
    patch_suggestions = _build_patch_suggestions(cut_sets, blocking_findings, review_findings)

    verdict = _overall_verdict(entries)
    exit_code = 0 if verdict == "PASS" else 1
    if verdict == "BLOCK":
        summary = (
            f"BLOCK: {sum(1 for b in blocking_findings if b.get('reason') == 'undeclared_credential')} blocking "
            f"endpoint path(s) and {sum(1 for b in blocking_findings if b.get('reason') == 'smoke_failed')} smoke failure(s)"
        )
    elif verdict == "REVIEW":
        summary = f"REVIEW: {len(review_findings)} reachable dynamic/ambiguous finding(s) require review"
    else:
        summary = "PASS: no undeclared credential paths and no unresolved dynamic findings"

    head_label = head_label or str(head_dir)
    base_info = None
    if base_result is not None:
        base_label = base_label or str(base_dir)
        base_info = {
            "label": base_label,
            "fingerprint": base_result["fingerprint"],
            "verdict": base_result["verdict"],
            "exit_code": base_result["exit_code"],
            "entry_count": len(base_result["entries"]),
            "endpoint_path_count": len(base_result["endpoint_index"]),
        }
    passport = {
        "schema_version": "1.0",
        "tool": {"name": "AgentRelease Passport", "version": __version__},
        "base": base_info,
        "head": {
            "label": head_label,
            "fingerprint": head_result["fingerprint"],
            "verdict": head_result["verdict"],
            "exit_code": head_result["exit_code"],
            "entry_count": len(entries),
            "endpoint_path_count": len(head_result["endpoint_index"]),
        },
        "policy": {
            "sha256": policy.sha256,
            "rule_count": len(policy.rules),
            "default_class": policy.default["class"],
        },
        "verdict": verdict,
        "exit_code": exit_code,
        "summary": summary,
        "entries": entries,
        "delta": delta,
        "blocking_findings": blocking_findings,
        "review_findings": review_findings,
        "cut_sets": cut_sets,
        "patch_suggestions": patch_suggestions,
        "digest": None,
    }
    digest_payload = _digest_payload(passport)
    canonical = json.dumps(digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    passport["digest"] = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return _json_safe(passport)


def render_text(passport):
    lines = []
    lines.append("AgentRelease Passport - diff-scoped runpath gate")
    if passport["base"] is not None:
        lines.append(f"Base: {passport['base']['label']} -> {passport['base']['verdict']} ({passport['base']['fingerprint'][:19]}...)")
        lines.append(f"Head: {passport['head']['label']} -> {passport['head']['verdict']} ({passport['head']['fingerprint'][:19]}...)")
    else:
        lines.append(f"Snapshot: {passport['head']['label']} -> {passport['head']['verdict']} ({passport['head']['fingerprint'][:19]}...)")
    lines.append(f"Verdict: {passport['verdict']} (exit {passport['exit_code']})")
    lines.append(f"Summary: {passport['summary']}")
    if passport["base"] is not None:
        delta = passport["delta"]
        lines.append(
            f"Delta vs base: +{len(delta['added_paths'])} added, -{len(delta['removed_paths'])} removed, "
            f"{delta['unchanged_path_count']} unchanged"
        )
    lines.append("")
    lines.append("ENTRIES")
    for entry in passport["entries"]:
        lines.append(
            f"- {entry['id']}: {entry['verdict']} | declared={entry['declared_credentials']} "
            f"required={entry['required_credentials']} undeclared={entry['undeclared_credentials']}"
        )
        smoke = entry.get("smoke")
        if smoke:
            if not smoke.get("ran"):
                status = "SKIPPED"
            elif smoke.get("ok"):
                status = "OK"
            else:
                status = "FAILED"
            lines.append(
                f"    smoke: {status} exit={smoke.get('exit_code')} expected_exit={smoke['expected_exit']} "
                f"signature={smoke.get('stdout_signature')!r}"
            )
            if smoke.get("failure_reason"):
                lines.append(f"    smoke failure: {smoke['failure_reason']}")
        for res in entry["reachable_resources"]:
            label = "BLOCKING" if res["blocking"] else res["resource_class"]
            cred = res["required_credential"] or "none"
            lines.append(
                f"    resource [{res['resource_class']}] {res['url']} credential={cred} ({label})"
            )
            for path in res["paths"]:
                new_tag = " [NEW vs base]" if path["is_new"] else ""
                lines.append(f"      path{new_tag}: {path['path_str']}")
        for unk in entry["unknown_findings"]:
            lines.append(f"    REVIEW [{unk['kind']}] {unk['detail']} at {unk['file']}:{unk['line']}")
            lines.append(f"      path: {unk['path_str']}")
    if passport["blocking_findings"]:
        lines.append("")
        lines.append("BLOCKING FINDINGS")
        for index, blocker in enumerate(passport["blocking_findings"], start=1):
            if blocker["reason"] == "undeclared_credential":
                lines.append(
                    f"{index}. [{blocker['entry_id']}] undeclared credential '{blocker['credential']}' "
                    f"for {blocker['resource_class']} resource {blocker['url']}"
                )
                lines.append(f"   path: {blocker['path_str']}")
            else:
                lines.append(f"{index}. [{blocker['entry_id']}] {blocker['reason']}: {blocker.get('detail')}")
                lines.append(f"   {blocker.get('path_str')}")
    if passport["review_findings"]:
        lines.append("")
        lines.append("REVIEW FINDINGS (UNKNOWN - never PASS)")
        for index, finding in enumerate(passport["review_findings"], start=1):
            lines.append(
                f"{index}. [{finding['entry_id']}] {finding['kind']}: {finding['detail']} "
                f"at {finding['file']}:{finding['line']}"
            )
            lines.append(f"   path: {finding['path_str']}")
    if passport["cut_sets"]:
        lines.append("")
        lines.append("MINIMAL BLOCKING CUT SETS")
        for cs in passport["cut_sets"]:
            lines.append(f"- {cs['id']} [{cs['kind']}] {cs['description']}")
            for action in cs["actions"]:
                if action["op"] == "declare_credential":
                    lines.append(
                        f"    action: edit entry_manifest.json -> entries[id={action['entry_id']}]."
                        f"declared_credentials += ['{action['credential']}']"
                    )
                elif action["op"] == "remove_endpoint_edge":
                    lines.append(
                        f"    action: remove/guard egress call at {action['edge']['file']}:{action['edge']['line']} "
                        f"(literal at {action['endpoint_literal']['file']}:{action['endpoint_literal']['line']})"
                    )
                elif action["op"] == "remove_call_edge":
                    lines.append(f"    action: remove/guard call at {action['edge']['file']}:{action['edge']['line']}")
    if passport["patch_suggestions"]:
        lines.append("")
        lines.append("SUGGESTED MINIMAL ACTIONS")
        for suggestion in passport["patch_suggestions"]:
            if suggestion["kind"] in ("declare_credential", "remove_endpoint_edge", "multi_action", "fix_smoke", "resolve_unknown"):
                lines.append(f"- [{suggestion['kind']}] {suggestion['description']}")
    if passport["delta"]["added_paths"] or passport["delta"]["removed_paths"]:
        lines.append("")
        lines.append("DELTA DETAIL")
        for item in passport["delta"]["added_paths"]:
            lines.append(f"+ [{item['entry_id']}] {item['path_str']}")
        for item in passport["delta"]["removed_paths"]:
            lines.append(f"- [{item['entry_id']}] {item['path_str']}")
    lines.append("")
    lines.append("PASSPORT")
    lines.append(f"digest: {passport['digest']}")
    lines.append(f"policy_sha256: {passport['policy']['sha256']}")
    return "\n".join(lines)
