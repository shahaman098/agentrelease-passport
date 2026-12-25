"""A short Markdown report for a pull request."""
import ast
import json
from pathlib import Path

TITLES = {"PASS": "Cleared", "BLOCK": "Stopped", "REVIEW": "Needs a person"}


def _safe(text):
    """Text from the checked code must not be able to add Markdown, links or HTML to the report."""
    text = " ".join(str(text).split())
    return "`" + text.replace("`", "'") + "`"


def _route(steps):
    return [f"   {i}. {_safe(hop['label'])} at {_safe(hop['file'] + ':' + str(hop['line']))}" for i, hop in enumerate(steps, 1)]


def _entries(folder):
    if folder is None:
        return {}
    raw = json.loads((Path(folder) / "entry_manifest.json").read_text(encoding="utf-8"))
    return {e["id"]: set(e.get("declared_credentials") or ()) | {f"the {p} package" for p in e.get("approved_packages") or ()} for e in raw["entries"]}


def checklist_changes(base_dir, head_dir):
    """What a pull request changes in its own checklist: credentials it approves, and entry points it drops."""
    before, after = _entries(base_dir), _entries(head_dir)
    approved = [(e, c) for e, creds in after.items() for c in sorted(creds - before.get(e, set()))]
    return approved, [e for e in before if e not in after]


def render_markdown(passport, base_dir=None, head_dir=None):
    lines = [f"## AgentRelease Passport: {TITLES[passport['verdict']]}", ""]
    if passport["verdict"] == "PASS":
        lines += ["Every route the gate found out of this code is approved.", ""]
    for entry in passport["entries"]:
        for res in entry["reachable_resources"]:
            if not res["blocking"]:
                continue
            lines += [f"- {_safe(entry['id'])} can reach {_safe(res['url'])}. It needs the credential "
                      f"{_safe(res['required_credential'])}, and nobody approved that."]
            for path in res["paths"]:
                lines += _route(path["path"])
    seen = set()
    for finding in passport["review_findings"]:
        key = (finding["file"], finding["line"], finding["detail"])
        if key not in seen:
            seen.add(key)
            lines.append(f"- Cannot be traced: {_safe(finding['detail'])} at {_safe(finding['file'] + ':' + str(finding['line']))}")
    for finding in passport["blocking_findings"]:
        if finding["reason"] != "undeclared_credential":
            lines.append(f"- {_safe(finding['reason'])}: {_safe(finding.get('detail'))}")
    approved, dropped = checklist_changes(base_dir, head_dir) if base_dir is not None else ([], [])
    if approved or dropped:
        lines += ["", "**This change edits its own checklist. Check that you agree:**", ""]
        lines += [f"- {_safe(entry)} may now use {_safe(credential)}" for entry, credential in approved]
        lines += [f"- {_safe(entry)} is no longer checked" for entry in dropped]
    lines += ["", f"Digest: {_safe(passport['digest'])}", "", "This is static analysis of a subset of Python, not a security guarantee."]
    return "\n".join(lines)


def single_file_manifest(source, module="agent"):
    """Checklist for one pasted file, treated as a script: every function nothing else uses is a start.

    Also names the classes nothing uses, because the gate cannot check those.
    """
    body = ast.parse(source).body
    parts = {n.name: n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    uses = {name: {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} for name, node in parts.items()}
    for stmt in body:  # a table such as TOOLS = {...} passes its names on to whoever uses the table
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for name in {n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)} - set(parts):
                uses.setdefault(name, set()).update(n.id for n in ast.walk(stmt) if isinstance(n, ast.Name))

    def reach(name, seen):
        for other in uses.get(name, set()) - seen:
            seen.add(other)
            reach(other, seen)
        return seen

    used = {name: reach(name, set()) for name in uses}
    functions = [name for name, node in parts.items() if not isinstance(node, ast.ClassDef)]
    starts = [f for f in functions if not any(f in used[g] for g in functions if g != f)]
    covered = set(starts).union(*[used[f] for f in starts])
    loose = [n for n in body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom))]
    for name in {n.id for stmt in loose if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) for n in ast.walk(stmt) if isinstance(n, ast.Name)}:
        covered |= {name} | used.get(name, set())
    for name in functions:  # functions that only call each other
        if name not in covered:
            starts.append(name)
            covered |= {name} | used[name]
    entries = [{"id": f, "module": module, "function": f, "declared_credentials": [], "script": True} for f in starts]
    return {"schema": 1, "entries": entries}, [name for name in parts if name not in covered]
