"""Record docs/demo.mp4 from the real page. Needs Playwright, Chrome, ffmpeg, docs/ on port 8793.

Usage: make_video.py WORK_DIR [--dry]. Reuses WORK_DIR/<scene>.wav if present, else calls `narrate`.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(sys.argv[1])
URL = "http://localhost:8793/"
SLIDE = """<body style="margin:0;background:#f3f5ef;color:#17263a;font:34px/1.5 system-ui;height:100vh;display:grid;align-content:center;padding:0 160px;box-sizing:border-box"><div style="font-size:60px;font-weight:700;line-height:1.15;margin-bottom:36px">%s</div>%s</body>"""

SCENES = [
    ("intro", "An AI agent can read your tickets, your files and your messages. So one small pull request that adds one web address can send all of that somewhere new. And it's easy to miss in review."),
    ("page", "AgentRelease Passport is passport control for agent code. Here's a pull request for a made-up operations agent. It adds a weekly digest, and it looks harmless."),
    ("verdict", "The gate stops it. The new publish step can now reach an outside webhook, and nobody approved the credential that needs. It shows the whole route: five steps, across four files."),
    ("jump", "Every step links to the exact line. Here's the call. And here's the address, sitting in a config file a reviewer might skim past."),
    ("ask", "Now the AI part. A language model gets the findings and suggests a fix. But we don't trust it. These are recorded replies from a real run, and the gate is checking each one live on this page."),
    ("reject", "The first fix sounds convincing. The gate rejects it, because the address is still in the code. The second refers to text that isn't there. Each rejection goes back to the model with the reason."),
    ("accept", "The third fix passes. The A.I. can't approve its own credential, edit the rules, or open a different way out. A person still decides whether to use it."),
    ("clear", "Apply it, check again, and the code is cleared."),
    ("runtime", "Some code picks its destination while it's running. The gate can't trace that, so it doesn't guess. It asks for a person."),
    ("results", "We ran three models on two broken pull requests, three times each. On the webhook, only two of nine first fixes were accepted. Within three tries, eight of nine were. It's a small test, but it's why the checker matters."),
    ("end", "The gate is plain Python with forty tests, and it runs right in your browser. It covers part of Python, and it isn't a security guarantee. But it makes a hidden route visible before you ship it."),
]


def narration():
    for name, text in SCENES:
        out = WORK / f"{name}.wav"
        if not out.exists():
            subprocess.run(["narrate", text, "-o", str(out)], check=True, capture_output=True)
    return {n: float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0",
                                     str(WORK / f"{n}.wav")], check=True, capture_output=True, text=True).stdout) for n, _ in SCENES}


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
            page.add_style_tag(content="html{zoom:1.45} textarea{height:330px!important}")

        def show(selector, block="center"):
            page.locator(selector).first.evaluate("(n,b)=>n.scrollIntoView({behavior:'smooth',block:b})", block)

        def act(name):
            if name == "intro":
                page.set_content(SLIDE % ("One new web address is all it takes.", "What can your AI agent reach after this pull request?"))
            elif name == "page":
                page.goto(URL)
                zoom()
                page.locator(".stamp").wait_for(timeout=60000)
            elif name == "verdict":
                show(".stamp", "start")
            elif name == "jump":
                page.locator(".route button").nth(3).click()
                page.wait_for_timeout(4200)
                page.locator(".route button").nth(4).click()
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
                show(".stamp", "center")
            elif name == "runtime":
                page.locator("[data-case=reach-unknown]").click()
                show(".stamp", "center")
            elif name == "results":
                page.set_content(SLIDE % ("Webhook fixes the gate accepted", "<div>First try: <b>2 of 9</b></div><div>Within three tries: <b>8 of 9</b></div><p style='font-size:25px;color:#5b6878'>GPT-5.4 mini, Claude Sonnet 5.6 and Gemini 3 Flash, 3 runs each. On the easier runtime case, all 9 first fixes were accepted.</p>"))
            elif name == "end":
                page.set_content(SLIDE % ("AgentRelease Passport", "<div>See every route the gate finds. Approve it, or stop it.</div><p style='font-size:25px;color:#5b6878'>Synthetic voice. Example agent and data are made up.</p>"))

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
    inputs, filters = ["-i", str(video)], [f"[0:v]select='lt(t,{keep:.2f})+gte(t,{keep + gap:.2f})',setpts=N/25/TB[v]"]
    for i, (name, _) in enumerate(SCENES, 1):
        inputs += ["-i", str(WORK / f"{name}.wav")]
        ms = int(starts[name] * 1000) + 200
        filters.append(f"[{i}:a]aresample=48000,adelay={ms}:all=1[a{i}]")
    mix = "".join(f"[a{i}]" for i in range(1, len(SCENES) + 1))
    filters.append(f"{mix}amix=inputs={len(SCENES)}:normalize=0,loudnorm=I=-16:TP=-1.5[a]")
    subprocess.run(["ffmpeg", "-v", "error", "-y", *inputs, "-filter_complex", ";".join(filters), "-map", "[v]", "-map", "[a]",
                    "-t", f"{total:.2f}", "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
                    "-movflags", "+faststart", str(ROOT / "docs/demo.mp4")], check=True)
    print(json.dumps({"seconds": round(total, 1), "starts": {k: round(v, 1) for k, v in starts.items()}}))


if __name__ == "__main__":
    main()
