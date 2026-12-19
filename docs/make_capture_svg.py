#!/usr/bin/env python3
"""Generate static SVG terminal captures from real CLI output (no network)."""
import html
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)


def capture(name, argv, env_extra=None):
    import os

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_extra:
        env.update(env_extra)
    completed = subprocess.run(
        [sys.executable, str(ROOT / "gate.py"), *argv],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    lines = []
    lines.append(f"$ python3 gate.py {' '.join(argv)}")
    lines.extend((completed.stdout + completed.stderr).rstrip("\n").splitlines())
    lines.append(f"[process exit code: {completed.returncode}]")
    return lines


def write_svg(filename, title, lines, max_lines=80):
    lines = lines[:max_lines]
    char_w = 7.25
    line_h = 17
    pad = 20
    width = max(900, int(max((len(line) for line in lines), default=80) * char_w) + pad * 2)
    height = pad * 2 + 34 + len(lines) * line_h
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        f'<rect x="0" y="0" width="{width}" height="30" fill="#1e293b"/>',
        f'<text x="{pad}" y="20" fill="#94a3b8" font-family="Menlo, Consolas, monospace" font-size="12">{html.escape(title)}</text>',
        f'<g font-family="Menlo, Consolas, monospace" font-size="13" fill="#e2e8f0">',
    ]
    y = 34 + pad
    for line in lines:
        color = "#e2e8f0"
        if "BLOCK" in line or "FAIL" in line or "ERROR" in line or "REVIEW" in line:
            color = "#fca5a5"
        elif "PASS" in line or "[OK]" in line or "OK " in line:
            color = "#86efac"
        if line.startswith("$ "):
            color = "#93c5fd"
        parts.append(
            f'<text x="{pad}" y="{y}" fill="{color}" xml:space="preserve">{html.escape(line)}</text>'
        )
        y += line_h
    parts.append("</g></svg>")
    (OUT / filename).write_text("\n".join(parts) + "\n", encoding="utf-8")


def main():
    captures = [
        ("01-base-pass.svg", "python3 gate.py check fixtures/base", capture("base", ["check", "fixtures/base"])),
        ("02-pr-block.svg", "python3 gate.py compare fixtures/base fixtures/pr", capture("pr", ["compare", "fixtures/base", "fixtures/pr"])),
        ("03-pr-declared-pass.svg", "python3 gate.py compare fixtures/base fixtures/pr-declared", capture("declared", ["compare", "fixtures/base", "fixtures/pr-declared"])),
        ("04-smoke-pass.svg", "python3 gate.py smoke fixtures/pr", capture("smoke", ["smoke", "fixtures/pr"])),
        ("05-reach-unknown-review.svg", "python3 gate.py check fixtures/reach-unknown", capture("unknown", ["check", "fixtures/reach-unknown"])),
        ("06-parse-error.svg", "python3 gate.py check fixtures/neg-parse-error", capture("parse", ["check", "fixtures/neg-parse-error"])),
    ]
    for filename, title, lines in captures:
        write_svg(filename, title, lines)
        print("wrote", OUT / filename)


if __name__ == "__main__":
    main()
