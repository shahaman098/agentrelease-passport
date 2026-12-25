"""Bundle the real gate code, fixtures and recorded AI runs for docs/index.html."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECORDED_MODEL = "openai/gpt-5.4-mini"


def tree(folder, pattern="*"):
    return {p.relative_to(folder).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(folder.rglob(pattern)) if p.is_file() and "__pycache__" not in p.parts and p.name != "SOURCE.md"}


def recorded(case):
    """The recorded run to replay: the longest accepted one, so a rejection is visible if there was one."""
    rows = json.loads((ROOT / "ai_runs/eval.json").read_text(encoding="utf-8"))
    rows = [r for r in rows if r["model"] == RECORDED_MODEL and r["case"] == case and r.get("accepted")]
    best = max(rows, key=lambda r: len(r["attempts"]))
    return {"model": best["model"], "run": best["run"],
            "attempts": [{"explanation": a["explanation"], "edits": a["edits"]} for a in best["attempts"]]}


bundle = {
    "gate": tree(ROOT / "passport_gate", "*.py"),
    "policy": (ROOT / "policy/credential_policy.json").read_text(encoding="utf-8"),
    "snapshots": {n: tree(ROOT / "fixtures" / n) for n in ("base", "pr", "pr-switch", "pr-benign", "reach-unknown", "own-code", "real-airlock")},
    "changed": {"real-airlock": ["backend/app/__init__.py", "backend/app/agent.py", "backend/app/main.py"]},
    "recorded": {"pr": recorded("pr"), "reach-unknown": recorded("reach-unknown")},
}
(ROOT / "docs/bundle.json").write_text(json.dumps(bundle, indent=1) + "\n", encoding="utf-8")
print("docs/bundle.json written;", {k: len(v["attempts"]) for k, v in bundle["recorded"].items()}, "recorded attempts")
