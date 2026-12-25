"""Record docs/demo.mp4 from the real page. Needs Playwright, Chrome, ffmpeg, docs/ on port 8793.

Usage: make_video.py WORK_DIR [--dry]. WORK_DIR holds one <scene>.wav per scene, and headshot.png if wanted.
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

STEPS = ("The pull request|Python code and config", "Read, never run|calls, imports, settings", "Map the routes|entry point to web address", "Compare|with the last release", "Verdict|clear, stop or ask a person")
HOW = """<body style="margin:0;background:#f3f5ef;color:#17263a;height:100vh;box-sizing:border-box;padding:0 90px;font:26px/1.4 system-ui;display:grid;align-content:center">
<div style="font-size:60px;font-weight:700;margin-bottom:60px">Fixed rules decide, not the AI</div>
<div style="display:grid;grid-template-columns:repeat(5,1fr);gap:50px">%s</div>
<div style="margin:0 0 0 512px;width:1074px;border:4px solid #b3261e;border-top:0;height:80px;border-radius:0 0 18px 18px;box-sizing:border-box;position:relative"><span style="position:absolute;left:-15px;top:-4px;border:13px solid transparent;border-top:0;border-bottom:20px solid #b3261e"></span></div>
<div style="margin:26px 0 0 512px;width:1074px;text-align:center"><b>Stopped?</b> An AI suggests a fix, and it goes through the same check.<br><span style="color:#5b6878">Rejected fixes go back with the reason. A person applies the one that passes.</span></div></body>"""

REPORT = """<body style="margin:0;background:#f3f5ef;color:#17263a;height:100vh;box-sizing:border-box;padding:70px 120px;font:30px/1.5 system-ui"><div style="font-size:50px;font-weight:700;margin-bottom:30px">%s</div><pre style="background:#fff;border:1px solid #d5dbd3;border-radius:14px;padding:34px;font:25px/1.6 ui-monospace,Menlo,monospace;white-space:pre-wrap">%s</pre></body>"""

SCENES = [
    ("intro", "A fake email tool for AI agents added one line of code. That line copied every email to a stranger. This is AgentRelease Passport."),
    ("page", "It's passport control for AI agent code. Here's a pull request for a made-up agent. It looks harmless."),
    ("verdict", "But the gate stops it, and the map shows why. The agent can now send data to an outside address, and nobody approved that."),
    ("jump", "Every step links to the exact line. Here's the call. And here's the address, sitting in a configuration file."),
    ("ask", "So I asked an AI for a fix, but I don't trust it. These are recorded replies, and the gate checks each one live."),
    ("reject", "The first fix sounds good, but the address is still in the code. Rejected. The second tries to change text that isn't there. Rejected."),
    ("accept", "The third one passes. The AI can't approve itself or change the rules, and a person still decides."),
    ("clear", "I applied it, checked again, and the code is cleared."),
    ("own", "You can paste in your own agent too. This one picks a tool while it runs, and the gate still finds the route to Slack."),
    ("runtime", "If the gate can't tell where the data goes, it doesn't guess. It asks a person."),
    ("real", "This is a real commit from one of my own projects. The change never mentions this address, but its new upload page leads to it."),
    ("github", "It also runs as a GitHub Action, so every pull request gets this check."),
    ("how", "Here's how it works. The gate reads the code without running it. It follows calls and settings to a web address, then compares that with the last release. Fixed rules decide, not the AI."),
    ("branches", "And when AI agents work in parallel, two safe branches can open a route together. It catches that too."),
    ("results", "I tested three AI models, three times each. On this leak, only two of nine first fixes passed. Within three tries, eight of nine did."),
    ("commits", "I also ran it on 211 real commits from my own projects. 142 added nothing new. 18 opened a route that needs approval, and 41 needed a person."),
    ("end", "It covers part of Python, and it isn't a guarantee. But it shows you the hidden route before you ship it. Try it yourself. Thank you."),
]


def narration():
    """WORK_DIR/<scene>.wav for every scene, recorded by a person."""
    return {name: float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(WORK / f"{name}.wav")],
                                       check=True, capture_output=True, text=True).stdout) for name, _ in SCENES}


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
        parts = re.split(r"(?<=[.?!])\s+(?=[A-Z])", text)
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

        def act(name):
            if name in ("github", "branches", "switch", "own", "real"):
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
                return
            if name == "intro":
                page.set_content(SLIDE % ("One added line is all it takes.", "<div>In 2025, a fake email tool for AI agents copied every message to an outsider.</div><p style='font-size:25px;color:#5b6878'>postmark-mcp 1.0.16. The Register, 29 September 2025.</p>"))
                page.screenshot(path=str(WORK / "title.png"))
            elif name == "page":
                page.goto(URL)
                zoom()
                page.locator(".stamp").wait_for(timeout=60000)
            elif name == "verdict":
                show("#map", "start")
                page.wait_for_timeout(lengths[name] * 600)
                show(".stamp", "start")
            elif name == "jump":
                page.locator(".route button").nth(3).click()
                page.wait_for_timeout(lengths[name] * 550)
                page.locator(".route button").nth(4).click()
                page.wait_for_timeout(600)
                page.screenshot(path=str(WORK / "hook.png"))
            elif name == "ask":
                show("#aiCard", "start")
            elif name == "reject":
                page.locator("#ai").click()
                page.wait_for_timeout(500)
                show(".try", "start")
                page.wait_for_timeout(lengths[name] * 480)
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
            elif name == "how":
                page.set_content(HOW % "".join("<div style='background:#fff;border:2px solid #17263a;border-radius:14px;padding:30px 22px;min-height:120px'><b style='font-size:31px'>%s</b><br><span style='color:#5b6878'>%s</span></div>" % tuple(s.split("|")) for s in STEPS))
            elif name == "commits":
                page.set_content(SLIDE % ("211 real commits, 35 public projects", "<div><b>142</b> added nothing new</div><div><b>41</b> needed a person</div><div><b>18</b> opened a route that needs approval</div><p style='font-size:25px;color:#5b6878'>All my own repositories, commits that changed Python. The other 10: 7 had no entry point, and 3 added a route to a public or local address.</p>"))
            elif name == "results":
                page.set_content(SLIDE % ("Webhook fixes the gate accepted", "<div>First try: <b>2 of 9</b></div><div>Within three tries: <b>8 of 9</b></div><p style='font-size:25px;color:#5b6878'>GPT-5.4 mini, Claude Sonnet 5.6 and Gemini 3 Flash, 3 runs each. On the easier runtime case, all 9 first fixes were accepted.</p>"))
            elif name == "end":
                page.set_content(SLIDE % ("AgentRelease Passport", "<div>See every route the gate finds. Approve it, or stop it.</div><div style='margin-top:30px'><b>shahaman098.github.io/agentrelease-passport</b></div><p style='font-size:25px;color:#5b6878'>Apart from the real commit, the examples are made up.</p>"))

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
               f"[title][hook]overlay=enable='between(t,5.4,{keep:.2f})':eof_action=pass[plain]"]
    spoken = [name for name, _ in SCENES]
    for i, name in enumerate(spoken, 3):
        inputs += ["-i", str(WORK / f"{name}.wav")]
        ms = int(starts[name] * 1000) + 200
        filters.append(f"[{i}:a]aresample=48000,adelay={ms}:all=1[a{i}]")
    mix = "".join(f"[a{i}]" for i in range(3, len(spoken) + 3))
    filters.append(f"{mix}amix=inputs={len(spoken)}:normalize=0,loudnorm=I=-16:TP=-1.5[a]")
    face = WORK / "headshot.png"
    if face.exists():  # a round picture of the speaker in the corner
        inputs += ["-i", str(face)]
        filters += [f"[{len(spoken) + 3}:v]crop='min(iw,ih)':'min(iw,ih)':(iw-ow)/2:0,scale=440:440,format=rgba,"
                    "geq=r='if(lte(hypot(X-220,Y-220),204),r(X,Y),255)':g='if(lte(hypot(X-220,Y-220),204),g(X,Y),255)':b='if(lte(hypot(X-220,Y-220),204),b(X,Y),255)':"
                    "a='255*clip(219-hypot(X-220,Y-220),0,1)',scale=170:170[face]", "[plain][face]overlay=W-w-20:H-h-20[v]"]
    else:
        filters.append("[plain]null[v]")
    subprocess.run(["ffmpeg", "-v", "error", "-y", *inputs, "-filter_complex", ";".join(filters), "-map", "[v]", "-map", "[a]",
                    "-t", f"{total:.2f}", "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
                    "-movflags", "+faststart", str(ROOT / "docs/demo.mp4")], check=True)
    write_subtitles(starts, lengths)
    print(json.dumps({"seconds": round(total, 1), "starts": {k: round(v, 1) for k, v in starts.items()}}))


if __name__ == "__main__":
    main()
