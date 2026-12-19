# Devpost submission draft (not yet submitted)

Status: **draft only**. Local artifacts are ready: `docs/demo.mp4` is a 2:47 captioned offline demo built from real CLI outputs, and `docs/screenshots/` holds SVG and PNG captures of the key states. No GitHub push, video upload, or Devpost submission was performed because the build rules forbid publishing or sending anything. The entrant must push the repository, upload `docs/demo.mp4` and screenshots if Devpost requires files, paste accessible links, verify them logged out, and submit before 2026-12-25T22:00:00Z (target 18:00Z).

## Title

AgentRelease Passport: Diff-Scoped Runpath Gate for Autonomous Agent Releases

## Tagline

Offline release gate that turns a Python agent PR diff into a source-cited reachability passport, PASS or BLOCK verdict, and minimal patch suggestion.

## Description

### Problem

Security reviewers on small teams inspect an agent pull request and run a demo once, but configuration indirection, plugin loading, and helper calls hide which external resources become reachable. They also cannot consistently record whether an entry point still runs without credentials, so review notes are subjective and hard to compare across releases.

### What it does

AgentRelease Passport takes a base snapshot, a PR snapshot, an entry manifest, and an offline URL credential policy. It parses Python with `ast`, follows declared entries through functions, methods, imports, config dicts, environment defaults, plugin registries, and simple class initialization, and records every external endpoint edge with `file:line` provenance. It then produces:

- a diff-scoped delta between base and PR reachability,
- a per-entry passport with reachable resources, resource classes, required versus declared credential classes, smoke invocation, expected exit signature, and verdict,
- minimal blocking cut sets and patch suggestions: declare the missing credential or remove/guard the endpoint edge,
- a deterministic digest and both human text and machine JSON output,
- fail-closed ERROR for malformed/missing manifests and parse errors, and UNKNOWN/REVIEW for reachable dynamic constructs or ambiguous sinks.

The bundled demo PR adds `release.publish -> save -> summarize -> DispatchPlugin.fetch -> https://hooks.summarize.example/v1/dispatch` with `webhook_signing` undeclared. Base is PASS, PR is BLOCK with the cited path, declaring `webhook_signing` is PASS with a new digest, and removing the endpoint edge is PASS with a different digest. The credential-free smoke command exits 0 with `TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee` and fails when the local fixture is mutated.

### How it works

Python standard library only. `gate.py` drives `passport_gate/analyzer.py` (AST reachability and provenance), `passport_gate/policy.py` (offline URL rule classification), `passport_gate/engine.py` (diff, passport, cut sets, digest, rendering), and `passport_gate/smoke.py` (sanitized offline smoke runner). See `README.md` and `docs/architecture.svg`.

### Judge run instructions

```bash
python3 gate.py demo
python3 -m unittest discover -s tests -v
```

No API keys, private accounts, packages, or network access are required. Outputs and exact expected states are documented in `README.md`.

### Supported subset and limitations

This is supported-subset static analysis for Python, not a complete security or soundness guarantee. JavaScript/TypeScript/Go, external JSON/YAML/TOML configs, reflection/eval/dynamic imports, and live credential validation are out of scope. Reachable dynamic constructs are reported as UNKNOWN/REVIEW and never PASS. See the Limitations section in `README.md`.

## Required artifacts checklist

- [ ] Public GitHub repository link: `<TODO: push local repo and paste URL>`
- [x] Source, base/PR fixtures, patched variants, policy, tests, README quickstart exist locally.
- [ ] Demo video (2-3 minutes): local recorded demo exists at `docs/demo.mp4` (2:47, 1920x1080, captions); upload and paste accessible link `<TODO: video URL>`.
- [x] Screenshots: SVG and PNG captures exist under `docs/screenshots/` (base PASS, PR BLOCK, declared PASS, smoke PASS, REVIEW, ERROR); upload if Devpost requires files.
- [x] Project description: this file.
- [ ] Verify repository and video links logged out.
- [ ] Confirm registered solo entrant and current Devpost fields, then submit under the entrant account before deadline.
