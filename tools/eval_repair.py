"""Measure how often a model's first fix survives the gate. Needs AI_API_KEY and AI_BASE_URL."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ai_client import model_client  # noqa: E402
from passport_gate.policy import load_policy  # noqa: E402
from passport_gate.repair import repair  # noqa: E402

CASES = {"pr": ("base", "pr"), "reach-unknown": (None, "reach-unknown")}
RUNS = 3


def one(job):
    model, case, run = job
    base, head = CASES[case]
    fixtures = ROOT / "fixtures"
    row = {"model": model, "case": case, "run": run}
    try:
        policy = load_policy(ROOT / "policy/credential_policy.json")
        row.update(repair(str(fixtures / base) if base else None, str(fixtures / head), policy, model_client(model, timeout=60)))
    except Exception as exc:  # noqa: BLE001 - a failed request is a result to report, not to hide
        row["error"] = str(exc)
    return row


if __name__ == "__main__":
    jobs = [(m, c, r) for m in sys.argv[1:] for c in CASES for r in range(1, RUNS + 1)]
    with ThreadPoolExecutor(6) as pool:
        rows = list(pool.map(one, jobs))
    (ROOT / "ai_runs").mkdir(exist_ok=True)
    (ROOT / "ai_runs/eval.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    for model in sys.argv[1:]:
        for case in CASES:
            mine = [r for r in rows if r["model"] == model and r["case"] == case]
            good = [r for r in mine if "error" not in r]
            first = sum(r["attempts"][0]["result"]["accepted"] for r in good)
            print(f"{model:32} {case:14} first try {first}/{len(good)}  within 3 {sum(r['accepted'] for r in good)}/{len(good)}  request errors {len(mine) - len(good)}")
