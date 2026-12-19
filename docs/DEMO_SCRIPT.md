# Demo video script (target length 2:30)

This script follows only commands that exist in `README.md`. It shows no network access and no credentials. The recorded offline demo is `docs/demo.mp4` (2:47, 1920x1080, on-screen captions, built from real CLI outputs); the timed section labels below are the target script, with output readability expanded in the recording. Uploading/publishing the video remains an entrant account step in `docs/SUBMISSION.md`.

## 0:00 - 0:15 | Title and problem (15s)

On screen: repository root.

Narration:
"AgentRelease Passport is a diff-scoped runpath gate for autonomous agent releases. It turns a base snapshot, a PR snapshot, and an entry manifest into a source-cited release passport and a PASS or BLOCK verdict, offline with only the Python standard library."

Run:

```bash
python3 --version
```

## 0:15 - 0:35 | One-command quickstart (20s)

Run:

```bash
python3 gate.py demo
```

Point out: base PASS, PR BLOCK, declared PASS, removed PASS, benign PASS with empty delta, smoke PASS, mutated smoke FAIL, dynamic fixture REVIEW, parse error ERROR. End on `Demo path result: ALL EXPECTED STATES OBSERVED`.

## 0:35 - 1:05 | PR BLOCK with source-cited path (30s)

Run:

```bash
python3 gate.py compare fixtures/base fixtures/pr
```

Narration while pointing at the output:
"Base is PASS. The PR adds entry release.publish. Its path goes publish_entry, save, summarize, DispatchPlugin.fetch, to the HTTPS webhook literal in agent/config.py line 8. The policy requires credential class webhook_signing, the entry declares none, so the gate returns BLOCK with exit code 1."

Point at the exact line:

```text
publish_entry (agent/entries.py:17) -> save (agent/entries.py:21) -> summarize (agent/pipeline.py:30) -> DispatchPlugin.fetch (agent/summarizer.py:10) -> https://hooks.summarize.example/v1/dispatch (agent/config.py:8)
```

## 1:05 - 1:25 | Cut sets and patch suggestions (20s)

Stay on the same output and show `MINIMAL BLOCKING CUT SETS`:

- `cut-1 [declare_credential]` adds `webhook_signing` to `release.publish` in `entry_manifest.json`.
- `cut-2 [remove_endpoint_edge]` removes or guards the egress call at `agent/summarizer.py:10`.

Optionally show `--format json` or `--json passport.json` and highlight the deterministic digest and delta.

## 1:25 - 1:50 | Fix flips verdict and changes digest (25s)

Run:

```bash
python3 gate.py compare fixtures/base fixtures/pr-declared
python3 gate.py compare fixtures/base fixtures/pr-removed
python3 gate.py compare fixtures/base fixtures/pr-benign
```

Narration:
"Declaring webhook_signing flips the verdict to PASS with digest sha256:75b79dc8.... Removing the endpoint edge also flips to PASS with a different digest sha256:287f9bc2.... The delta against base is empty for the removal and for the benign PR. Identical inputs give identical digests; the declaration copy changes the digest."

## 1:50 - 2:15 | Credential-free smoke test and mutation (25s)

Run:

```bash
python3 gate.py smoke fixtures/pr
echo "exit=$?"
```

Point out exit 0 and signature `TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee`.

Then break the local fixture (commands are in README):

```bash
tmp=$(mktemp -d)
cp -R fixtures/base "$tmp/base-mutated"
printf '[{"id":"OPS-999","title":"Mutated fixture","body":"changed"}]\n' > "$tmp/base-mutated/agent/smoke_fixtures/tickets.json"
python3 gate.py smoke "$tmp/base-mutated"; echo "exit=$?"
python3 gate.py compare fixtures/base "$tmp/base-mutated"; echo "exit=$?"
```

Point out nonzero exit and BLOCK with `smoke signature mismatch`.

## 2:15 - 2:30 | Fail-closed negative case, limits, and links (15s)

Run:

```bash
python3 gate.py check fixtures/reach-unknown
python3 gate.py check fixtures/neg-parse-error
```

Narration:
"Unresolved dynamic imports and ambiguous sinks are REVIEW, never PASS. A parse error is ERROR with exit 2. This is supported-subset static analysis, not a complete security guarantee. The README, tests, and fixtures are in the repository; Devpost links are listed there."

End card: repository link, README one-command quickstart, and limitation statement "supported-subset static analysis, not complete soundness."
