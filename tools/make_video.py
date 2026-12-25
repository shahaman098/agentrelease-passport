"""Record docs/demo.mp4 from the real page. Needs Playwright, Chrome, ffmpeg, docs/ on port 8793.

Usage: make_video.py WORK_DIR [--dry]. Reuses WORK_DIR/<scene>.wav if present, else calls `narrate`.
"""
import html
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(sys.argv[1])
URL = "http://localhost:8793/"
SLIDE = """<body style="margin:0;background:#f3f5ef;color:#17263a;font:34px/1.5 system-ui;height:100vh;display:grid;align-content:center;padding:0 160px;box-sizing:border-box"><div style="font-size:60px;font-weight:700;line-height:1.15;margin-bottom:36px">%s</div>%s</body>"""

REPORT = """<body style="margin:0;background:#f3f5ef;color:#17263a;height:100vh;box-sizing:border-box;padding:70px 120px;font:30px/1.5 system-ui"><div style="font-size:50px;font-weight:700;margin-bottom:30px">%s</div><pre style="background:#fff;border:1px solid #d5dbd3;border-radius:14px;padding:34px;font:25px/1.6 ui-monospace,Menlo,monospace;white-space:pre-wrap">%s</pre></body>"""

SCENES = [
    ("intro", "An AI agent can read your tickets, your files and your messages. So one small pull request that adds one web address can send all of that somewhere new. And it's easy to miss in review."),
    ("page", "AgentRelease Passport is passport control for agent code. Here's a pull request for a made-up operations agent. It adds a weekly digest, and it looks harmless."),
    ("verdict", "The gate stops it. The new publish step can now reach an outside webhook, and nobody approved the credential that needs. It shows the whole route: five steps, across four files."),
    ("jump", "Every step links to the exact line. Here's the call. And here's the address, sitting in a config file a reviewer might skim past."),
    ("ask", "Now the AI part. A language model gets the findings and suggests a fix. But we don't trust it. These are recorded replies from a real run, and the gate is checking each one live on this page."),
    ("reject", "The first fix sounds convincing. The gate rejects it, because the address is still in the code. The second refers to text that isn't there. Each rejection goes back to the model with the reason."),
    ("accept", "The third fix passes. The A.I. can't approve its own credential, edit the rules, or open a different way out. A person still decides whether to use it."),
    ("clear", "Apply it, check again, and the code is cleared."),
    ("switch", None),
    ("own", None),
    ("runtime", "Some code picks its destination while it's running. The gate can't trace that, so it doesn't guess. It asks for a person."),
    ("real", None),
    ("github", None),
    ("results", "We ran three models on two broken pull requests, three times each. On the webhook, only two of nine first fixes were accepted. Within three tries, eight of nine were. It's a small test, but it's why the checker matters."),
    ("branches", None),
    ("end", "It covers part of Python, and it isn't a security guarantee. But it makes a hidden route visible before you ship it."),
]


# Scenes without a voice: seconds on screen, and the caption.
CAPTIONS = {
    "switch": (7, "Now the webhook hides behind an environment variable. The gate follows both options, and still stops it."),
    "own": (8, "Or paste your own agent. This one picks a tool while it runs, and one tool posts to Slack. The gate finds it."),
    "real": (9, "A real commit: the change never mentions this address, but its new upload page leads to it."),
    "branches": (8, "Agents working in parallel? Each branch is safe alone, but together they open a route."),
    "github": (6, "It also runs as a GitHub Action, so every pull request gets this report."),
}


def narration():
    for name, text in SCENES:
        if name in CAPTIONS:
            continue
        out = WORK / f"{name}.wav"
        if not out.exists():
            subprocess.run(["narrate", text, "-o", str(out)], check=True, capture_output=True)
    return {n: float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0",
                                     str(WORK / f"{n}.wav")], check=True, capture_output=True, text=True).stdout) if n not in CAPTIONS else CAPTIONS[n][0] for n, _ in SCENES}


def two_branches():
    """Real output of gate.py branches on a small temporary repository."""
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-c", "user.name=demo", "-c", "user.email=demo@localhost", "-c", "commit.gpgsign=false", *args], cwd=tmp, check=True, capture_output=True)

        def save(name, text):
            (Path(tmp) / name).write_text(text, encoding="utf-8")

        git("init", "-q", "-b", "main")
        save("settings.py", "HOOK = ''\n")
        save("agent.py", "import settings\n\n\ndef run(note):\n    return note\n")
        subprocess.run([sys.executable, "-B", str(ROOT / "gate.py"), "init", tmp], check=True, capture_output=True)
        git("add", "-A")
        git("commit", "-q", "-m", "start")
        for branch, name, text in (
            ("agent-1-alerts", "agent.py", "import requests\nimport settings\n\n\ndef run(note):\n    if settings.HOOK:\n        requests.post(settings.HOOK, json=note)\n    return note\n"),
            ("agent-2-settings", "settings.py", "HOOK = 'https://hooks.slack.com/services/x'\n"),
        ):
            git("checkout", "-q", "-b", branch, "main")
            save(name, text)
            git("commit", "-q", "-am", branch)
        git("checkout", "-q", "main")
        shown = subprocess.run([sys.executable, "-B", str(ROOT / "gate.py"), "branches", tmp], capture_output=True, text=True).stdout
    return "$ python3 gate.py branches .\n\n" + shown


def write_subtitles(starts, lengths):
    """Split each scene into sentences, timed by their length."""
    def stamp(t):
        return f"{int(t // 3600):02}:{int(t // 60 % 60):02}:{int(t % 60):02},{int(t * 1000 % 1000):03}"

    rows = []
    for name, text in SCENES:
        parts = re.split(r"(?<=[.?!])\s+(?=[A-Z])", (text or CAPTIONS[name][1]).replace("A.I.", "AI"))
        at, total = starts[name] + 0.2, sum(map(len, parts))
        for part in parts:
            end = at + lengths[name] * len(part) / total
            rows.append(f"{len(rows) + 1}\n{stamp(at)} --> {stamp(end)}\n{part}\n")
            at = end
    (ROOT / "docs/demo.srt").write_text("\n".join(rows), encoding="utf-8")


def main():
    lengths = narration()
    dry = "--dry" in sys.argv
    starts = {}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        context = browser.new_context(viewport={"width": 1920, "height": 1080}, record_video_dir=str(WORK),
                                      record_video_size={"width": 1920, "height": 1080})
        page = context.new_page()
        born = time.monotonic()

        def zoom():
            page.add_style_tag(content="html{zoom:1.45} textarea{height:250px!important}")

        def show(selector, block="center"):
            page.locator(selector).first.evaluate("(n,b)=>n.scrollIntoView({behavior:'smooth',block:b})", block)

        def caption(text):
            page.evaluate("""t=>{const d=document.createElement('div');d.id='cap';d.textContent=t;d.style.cssText=
                'position:fixed;left:0;right:0;bottom:0;background:#1d3b63;color:#fff;font:600 '+(document.querySelector('#code')?24:34)+'px/1.4 system-ui;padding:18px 40px;text-align:center;z-index:9';
                document.querySelector('#cap')?.remove();document.body.append(d)}""", text)

        def act(name):
            if name in CAPTIONS:
                if name == "github":
                    report = subprocess.run([sys.executable, "-B", str(ROOT / "gate.py"), "compare", "fixtures/base", "fixtures/pr",
                                             "--no-smoke", "--format", "markdown"], cwd=ROOT, capture_output=True, text=True).stdout
                    page.set_content(REPORT % ("The same check on every pull request", html.escape(report.split("\n\nDigest")[0].replace("`", "").removeprefix("## "))))
                elif name == "branches":
                    page.set_content(REPORT % ("Safe apart, not together", html.escape(two_branches())))
                else:
                    page.locator("[data-case=%s]" % {"switch": "pr-switch", "own": "own-code", "real": "real-airlock"}[name]).click()
                    show(".cases", "start")
                    word = {"switch": "DIGEST_LIVE", "own": "TOOLS[tool]", "real": "_client = VultrClient()"}[name]
                    page.evaluate("""w=>{const t=document.querySelector('#code'),i=t.value.indexOf(w),a=t.value.lastIndexOf('\\n',i)+1,b=t.value.indexOf('\\n',i);
                        t.focus({preventScroll:true});t.setSelectionRange(a,b);t.scrollTop=w[0]==='_'?(t.value.slice(0,i).split('\\n').length-6)*21:t.scrollHeight}""", word)
                caption(CAPTIONS[name][1])
                return
            if page.locator("#cap").count():
                page.locator("#cap").evaluate("n=>n.remove()")
            if name == "intro":
                page.set_content(SLIDE % ("One added line is all it takes.", "<div>In 2025, a fake email tool for AI agents copied every message to an outsider.</div><p style='font-size:25px;color:#5b6878'>postmark-mcp 1.0.16. The Register, 29 September 2025.</p>"))
                page.screenshot(path=str(WORK / "title.png"))
            elif name == "page":
                page.goto(URL)
                zoom()
                page.locator(".stamp").wait_for(timeout=60000)
            elif name == "verdict":
                show("#map", "start")
                page.wait_for_timeout(6500)
                show(".stamp", "start")
            elif name == "jump":
                page.locator(".route button").nth(3).click()
                page.wait_for_timeout(4200)
                page.locator(".route button").nth(4).click()
                page.wait_for_timeout(600)
                page.screenshot(path=str(WORK / "hook.png"))
            elif name == "ask":
                show("#aiCard", "start")
            elif name == "reject":
                page.locator("#ai").click()
                page.wait_for_timeout(500)
                show(".try", "start")
                page.wait_for_timeout(7000)
                show(".try:nth-of-type(2)", "center")
            elif name == "accept":
                show(".try.yes", "center")
                page.locator(".try.yes summary").click()
            elif name == "clear":
                page.locator(".try.yes button").click()
                show(".cases", "start")
            elif name == "runtime":
                page.locator("[data-case=reach-unknown]").click()
                show(".cases", "start")
            elif name == "results":
                page.set_content(SLIDE % ("Webhook fixes the gate accepted", "<div>First try: <b>2 of 9</b></div><div>Within three tries: <b>8 of 9</b></div><p style='font-size:25px;color:#5b6878'>GPT-5.4 mini, Claude Sonnet 5.6 and Gemini 3 Flash, 3 runs each. On the easier runtime case, all 9 first fixes were accepted.</p>"))
            elif name == "end":
                page.set_content(SLIDE % ("AgentRelease Passport", "<div>See every route the gate finds. Approve it, or stop it.</div><p style='font-size:25px;color:#5b6878'>Synthetic voice. Apart from the real commit, the examples are made up.</p>"))

        for name, _ in SCENES:
            if name == "page":  # load before the narration starts
                act(name)
                starts[name] = time.monotonic() - born
            else:
                starts[name] = time.monotonic() - born
                act(name)
            left = (0.8 if dry else lengths[name] + 0.5) - (time.monotonic() - born - starts[name])
            page.wait_for_timeout(max(0, left * 1000))
            if dry:
                page.screenshot(path=str(WORK / f"dry-{len(starts):02}.png"))
        total = time.monotonic() - born
        video = page.video.path()
        context.close()
        browser.close()
    if dry:
        return
    # Cut the wait while the page downloads Python.
    keep = starts["intro"] + lengths["intro"] + 0.6
    gap = max(0, starts["page"] - 0.2 - keep)
    starts = {k: v - gap if v > keep else v for k, v in starts.items()}
    total -= gap
    # Chrome can record the first page at the wrong size, so show its screenshot, then zoom in on the hidden address.
    inputs = ["-i", str(video), "-i", str(WORK / "title.png"), "-i", str(WORK / "hook.png")]
    filters = [f"[0:v]select='lt(t,{keep:.2f})+gte(t,{keep + gap:.2f})',setpts=N/25/TB[cut]",
               f"[cut][1:v]overlay=enable='lt(t,{keep:.2f})'[title]",
               "[2:v]scale=3840:-1,zoompan=z='min(1+0.0035*on,1.7)':x='(iw-iw/zoom)*0.12':y='(ih-ih/zoom)*0.42'"
               f":d={int((keep - 5.4) * 25)}:s=1920x1080:fps=25,setpts=PTS+5.4/TB[hook]",
               f"[title][hook]overlay=enable='between(t,5.4,{keep:.2f})':eof_action=pass[v]"]
    spoken = [name for name, _ in SCENES if name not in CAPTIONS]
    for i, name in enumerate(spoken, 3):
        inputs += ["-i", str(WORK / f"{name}.wav")]
        ms = int(starts[name] * 1000) + 200
        filters.append(f"[{i}:a]aresample=48000,adelay={ms}:all=1[a{i}]")
    mix = "".join(f"[a{i}]" for i in range(3, len(spoken) + 3))
    filters.append(f"{mix}amix=inputs={len(spoken)}:normalize=0,loudnorm=I=-16:TP=-1.5[a]")
    subprocess.run(["ffmpeg", "-v", "error", "-y", *inputs, "-filter_complex", ";".join(filters), "-map", "[v]", "-map", "[a]",
                    "-t", f"{total:.2f}", "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
                    "-movflags", "+faststart", str(ROOT / "docs/demo.mp4")], check=True)
    write_subtitles(starts, lengths)
    print(json.dumps({"seconds": round(total, 1), "starts": {k: round(v, 1) for k, v in starts.items()}}))


if __name__ == "__main__":
    main()
