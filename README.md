<div align="center">

# AgentRelease Passport

**Passport control for AI agent code.**<br>
See where a pull request can send your data before you ship it.

[![checks](https://github.com/shahaman098/agentrelease-passport/actions/workflows/checks.yml/badge.svg)](https://github.com/shahaman098/agentrelease-passport/actions/workflows/checks.yml) ![Python 3.9 or newer](https://img.shields.io/badge/python-3.9%2B-17263a) ![No packages to install](https://img.shields.io/badge/packages%20to%20install-none-2e7d4f) ![Built for SLAY HACKS 2026](https://img.shields.io/badge/SLAY%20HACKS-2026-b3261e)

**[Live demo](https://shahaman098.github.io/agentrelease-passport/)** · **[Video (2 min)](https://youtu.be/syiTUYsMKCg)** · [Use it](#use-it-on-your-project) · [Real commits](#tested-on-real-commits) · [How AI is used](#how-ai-is-used) · [Limits](#limitations-and-scope-statement)

<a href="https://youtu.be/syiTUYsMKCg"><img src="docs/screenshots/video.png" width="760" alt="Watch the two-minute demo video"></a>

</div>

A small pull request can quietly give an AI agent a new place to send your data. This gate traces routes from the agent's entry points to the outside world, stops the ones nobody approved, and checks any fix an AI suggests.

## How it works

![The gate reads a pull request without running it, maps the routes to web addresses, compares them with the last release, then clears it, stops it or asks a person. If it is stopped, an AI suggests a fix that goes through the same check.](docs/screenshots/how-it-works.png)

## Why it matters

In September 2025, a fake email tool for AI agents called `postmark-mcp` added one line that [copied every email to an outsider](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/). It had built trust over 15 versions first. That package was JavaScript and this gate reads Python, so it would not have caught that one. It looks for the same kind of change: a small edit that gives an agent somewhere new to send data.

GitHub's [scan for AI applications](https://docs.github.com/en/code-security/concepts/code-scanning/ai-applications-scanning-for-pull-requests) (in preview) looks for prompt injection, and its advice can't block a merge. This gate asks where data can go. It uses fixed rules, so the same code always gets the same verdict, and the check fails until someone approves the new route.

## Try it

**[Open the live demo](https://shahaman098.github.io/agentrelease-passport/)**. The page runs the real gate in your browser. Nothing to install and no key needed.

<table>
<tr>
<td width="50%"><img src="docs/screenshots/web-6-real-commit.png" alt="Real commit: stopped"><br><b>A real commit.</b> It never mentions this address, but a new page leads to it.</td>
<td width="50%"><img src="docs/screenshots/web-3-switch.png" alt="Webhook behind a switch: stopped"><br><b>Behind a switch.</b> The webhook hides behind a setting and is still stopped.</td>
</tr>
<tr>
<td><img src="docs/screenshots/web-4-needs-a-person.png" alt="Destination chosen at runtime: needs a person"><br><b>Not sure? It asks.</b> The address is only known at runtime, so a person decides.</td>
<td><img src="docs/screenshots/web-5-your-own-code.png" alt="Your own code: stopped"><br><b>Your own code.</b> Paste an agent and see where it can send data.</td>
</tr>
</table>

1. **Hidden webhook** is stopped at the border. The map shows the way out of the agent, and every step links to its line.
2. Choose **Ask the AI for a fix**. The first two suggestions are rejected and the third is accepted.
3. **Webhook behind a switch** hides the call behind an environment variable. The gate follows both options and still stops it.
4. **Real commit** shows [a commit](https://github.com/shahaman098/airlock/commit/f140e7db746dd53f0d64ab078fd70afb64e4c87b) from our project airlock. It adds web pages and never mentions the address the gate finds, but the new upload page leads to it.
5. **Your own code** takes any single Python file. Paste an agent and see where it can send data. It stays in your browser.
6. Edit any file and choose **Check this code**. The verdict comes from your code.

To run the page yourself, use `python3 -m http.server 8793 --directory docs` and open http://localhost:8793. It downloads Python for the browser (Pyodide) from a public CDN the first time.

## Use it on your project

Write the first checklist of places your agent starts from, then check it:

```bash
python3 gate.py init path/to/project --entry agent.app:run
python3 gate.py check path/to/project
```

Leave out `--entry` and it looks for likely ones, such as `main`, `run`, web routes and `@tool` functions. Read the list before you trust it.

To check every pull request, commit `entry_manifest.json` and add `.github/workflows/passport.yml`:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  passport:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shahaman098/agentrelease-passport@main
        with:
          path: "."
```

The check fails when a change adds a route nobody approved, and its summary shows the route. It only reads code: nothing from the pull request is run, and the rules come from this repository. A pull request can still edit its own checklist, so the summary points out any credential it approves for itself and any entry point it removes.

### Approve a package

The gate asks for a person when code calls a package it has not read, such as `openai` or `adaption`. Once you agree, add it to that entry point in `entry_manifest.json`:

```json
"approved_packages": ["openai"]
```

A new address given to an approved package, such as `base_url="https://..."`, is still checked.

### Check parallel branches

Coding agents often work side by side on separate branches. Two branches can each be safe and still open a route once both are merged. For example, one adds an optional alert, and the other fills in its address:

```bash
python3 gate.py branches path/to/repo --base main
```

```text
alerts        Cleared
config        Cleared
all together  Stopped         run can reach https://hooks.slack.com/services/x
```

It works on ordinary git branches, which is also how tools such as DevSwarm keep agents apart. We have not tested it inside DevSwarm. Your branches and files are not changed. Checking branches together needs git 2.38 or newer.

## Tested on real commits

Made-up examples only show what we thought of. So we ran the gate on our own public Python repositories: 211 commits from 35 repositories. That is every commit that changed Python code on their default branches, leaving out merges, forks and this project. The gate read the code and never ran it. Entry points were the ones `init` finds.

| What the commit added | Commits |
|---|---|
| Nothing new | 142 |
| A new route that needs approval | 18 |
| A new route to a public or local address | 3 |
| Something only a person can judge | 41 |
| No entry point found, so not checked | 7 |

We compared the routes with the changes, and looked by hand at the commits that seemed to add a network call the gate had not reported. That found mistakes our made-up examples had missed, now fixed and kept as tests in `tests/test_real_code.py`:

- **Off by default:** code that stops when an API key is missing was cleared, because the key's default is empty.
- **Unknown packages:** code sending data through a library the gate did not know was cleared.
- **Projects in a `src` folder** were not followed.

These are our own projects, so this is a check on real code, not an independent test.

## How AI is used

The gate finds the problem. A language model proposes a fix. The gate then checks the result from scratch, and sends a rejected fix back to the model with the reason, up to three times.

The model is never trusted. The gate refuses a fix that:

- edits the manifest to approve its own credential
- leaves the blocked address in the code
- reaches any new address
- uses code the gate cannot trace, such as a dynamic import
- edits a file outside the snapshot, or breaks the Python

It works on a temporary copy, never runs the model's code and never changes your files. A person applies the fix.

The page replays recorded model replies and checks each one live. To call a model yourself, use any OpenAI-compatible API. This sends the snapshot's Python files and manifest to that provider:

```bash
export AI_API_KEY=... AI_MODEL=gpt-5.4-mini
# optional: export AI_BASE_URL=https://your-provider/v1
python3 gate.py repair fixtures/base fixtures/pr
```

### What we measured

Three models, two broken pull requests, three runs each (18 runs, 24 December 2026). Raw results are in `ai_runs/eval.json`.

| Pull request | Accepted first time | Accepted within three tries |
|---|---|---|
| Hidden webhook | 2 of 9 | 8 of 9 |
| Destination chosen at runtime | 9 of 9 | 9 of 9 |

This is a small test on made-up code. Most first-try rejections were for leaving the blocked address in the source after removing the call. That rule is strict on purpose, and our instructions to the model did not mention it. "Accepted" means the gate passed the fix, not that a person would merge it.

---

# Reference

## Requirements and install

- Python 3.9 or newer. Tested with 3.9, 3.10, 3.11, 3.12, 3.13 and 3.14.
- No packages to install. Every command except `repair` works with no API key and no network.
- The gate is offline: the analyzer uses `ast` plus a local policy JSON, and the smoke command runs against bundled local fixture files.

Check the runtime:

```bash
python3 --version
```

## Quickstart: one offline command

Run this from the repository root:

```bash
python3 gate.py demo
```

It runs the complete offline demo path over the bundled fixtures and prints the base PASS, PR BLOCK with the cited path and cut sets, declared PASS, removed PASS, benign PASS, smoke PASS, mutated-smoke FAIL, REVIEW negative case, and ERROR negative case. Success ends with:

```text
=== 9. Negative parse-error fixture (expected ERROR, exit 2) ===
ERROR [parse_error]: SyntaxError in broken/entry.py:2: '[' was never closed (exit 2)

Demo path result: ALL EXPECTED STATES OBSERVED
```

Python 3.9 words the last error differently (`broken/entry.py:3: invalid syntax`).

Exit code is `0` when every expected state is observed.

## Test

```bash
python3 -m unittest discover -s tests -v
```

This runs the offline test suite (70 tests: 41 for the gate, 10 for the AI repair loop, 8 for the report, `init` and the GitHub Action, and 11 for patterns from real code and parallel branches). Success ends with `OK`. No test uses the network, paid APIs, or credentials. The smoke runner strips all non-essential environment variables, so ambient keys never reach snapshot code.

Targeted negative suite (F4, all offline):

```bash
python3 -m unittest tests.test_gate.TestF4Hardening -v
```

It covers parse errors and missing/invalid manifests (exit 2 `ERROR`), an undeclared credential through an alternate nested config path (`BLOCK`), declared credential (`PASS`), endpoint removal (`PASS`), unknown dynamic import/sink (`REVIEW`), ambiguous branch-return values (`REVIEW`, never `PASS`), smoke fixture mutation (nonzero), renamed endpoint/function/plugin and unknown host (`BLOCK`), fixture grounding, and the check that the analyzer/engine contain no hardcoded demo names. Additional regression tests cover positional-method/keyword-URL `requests.request` and `httpx.request` sinks, statically unreachable short-circuit operands, reachable right-hand operands behind an ambiguous short-circuit condition (`BLOCK`/`REVIEW`, never `PASS`), returned-value helper call hops, and parallel call sites requiring a multi-action cut set.

## Walk the demo path

All commands are run from the repository root.

### 1. Base snapshot is PASS

```bash
python3 gate.py check fixtures/base
echo "exit=$?"
```

Prints `Verdict: PASS (exit 0)`, the free-public GitHub API path for `release.notes`, and smoke status `OK exit=0` with signature `TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee`. `exit=0`.

### 2. PR snapshot is BLOCK with the new cited path

```bash
python3 gate.py compare fixtures/base fixtures/pr
echo "exit=$?"
```

Prints `Base: ... -> PASS`, `Head: fixtures/pr -> BLOCK`, `Verdict: BLOCK (exit 1)`, `Delta vs base: +1 added, -0 removed, 1 unchanged`. The blocking finding is:

```text
1. [release.publish] undeclared credential 'webhook_signing' for credential-required resource https://hooks.summarize.example/v1/dispatch
   path: publish_entry (agent/entries.py:17) -> save (agent/entries.py:21) -> summarize (agent/pipeline.py:30) -> DispatchPlugin.fetch (agent/summarizer.py:10) -> https://hooks.summarize.example/v1/dispatch (agent/config.py:8)
```

The passport marks `release.publish` as `declared=[] required=['webhook_signing'] undeclared=['webhook_signing']`. `exit=1`.

Write the machine-readable passport JSON at the same time (or use `--format json` to print JSON to stdout):

```bash
python3 gate.py compare fixtures/base fixtures/pr --json passport.json
```

### 3. Show cut sets and patch suggestions

The same command prints `MINIMAL BLOCKING CUT SETS` and `SUGGESTED MINIMAL ACTIONS`:

```text
- cut-1 [declare_credential] Declare credential 'webhook_signing' for entry 'release.publish' in entry_manifest.json
    action: edit entry_manifest.json -> entries[id=release.publish].declared_credentials += ['webhook_signing']
- cut-2 [remove_endpoint_edge] Remove or guard the egress call to https://hooks.summarize.example/v1/dispatch at agent/summarizer.py:10 (endpoint literal at agent/config.py:8)
    action: remove/guard egress call at agent/summarizer.py:10 (literal at agent/config.py:8)
```

Additional cut sets list the upstream calls (`save`, `summarize`, `DispatchPlugin.fetch`).

### 4. Apply the declaration or remove the endpoint

The two patched copies are bundled:

```bash
python3 gate.py compare fixtures/base fixtures/pr-declared
echo "exit=$?"
```

Prints `Verdict: PASS (exit 0)` and `digest: sha256:75b79dc8c77c6dcbb908b05a2c0ca454ff1b487836fcb2daa84e0b5f8f862014` (different from the PR digest `sha256:f237eba4a49331cd69f06772f150eddd2289898870268bed2d4a1e41786d9eab`).

```bash
python3 gate.py compare fixtures/base fixtures/pr-removed
echo "exit=$?"
```

Prints `Verdict: PASS (exit 0)`, `Delta vs base: +0 added, -0 removed, 1 unchanged`, and `digest: sha256:287f9bc2b14a7201495605e792265441e98e06c99f0531af3238d2bc5fbf108f`.

A benign PR with no new endpoint path passes with an empty delta:

```bash
python3 gate.py compare fixtures/base fixtures/pr-benign
```

Repeating an identical command produces the same digest. Changing the declared credential set changes the digest (the manifest fingerprint and passport entries are both part of the digest).

### 5. Credential-free smoke command

```bash
python3 gate.py smoke fixtures/pr
echo "exit=$?"
```

Prints:

```text
Smoke entry: smoke.triage
Command: {python} -B -m agent.smoke
Exit code: 0 (expected 0)
Stdout signature: 'TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee'
Expected signature: 'TRIAGE_SMOKE_OK tickets=3 digest=98f7931167ee'
Smoke result: PASS
```

`exit=0`. The smoke command runs with a stripped environment (no keys) against the bundled local JSON fixture.

Break the local fixture and observe nonzero/failure:

```bash
tmp=$(mktemp -d)
cp -R fixtures/base "$tmp/base-mutated"
printf '[{"id":"OPS-999","title":"Mutated fixture","body":"changed"}]\n' > "$tmp/base-mutated/agent/smoke_fixtures/tickets.json"
python3 gate.py smoke "$tmp/base-mutated"; echo "exit=$?"
python3 gate.py compare fixtures/base "$tmp/base-mutated"; echo "exit=$?"
```

The first command prints `Smoke result: FAIL (smoke signature mismatch: ...)` and `exit=1`. The compare prints `Verdict: BLOCK` with a `smoke_failed` finding and `exit=1`. Injecting an undeclared credential requirement is the PR case above (`fixtures/pr` adds the `webhook_signing` endpoint and the gate returns `BLOCK`, exit 1).

### 6. Negative cases: ERROR and UNKNOWN/REVIEW are never PASS

```bash
python3 gate.py check fixtures/neg-parse-error; echo "exit=$?"
python3 gate.py check fixtures/neg-missing-manifest; echo "exit=$?"
python3 gate.py check fixtures/reach-unknown; echo "exit=$?"
```

- Parse error: `ERROR [parse_error]: SyntaxError in broken/entry.py:2: '[' was never closed`, `exit=2`.
- Missing manifest: `ERROR [missing_manifest]: entry_manifest.json not found in ...`, `exit=2`.
- Dynamic import plus unresolved environment-only sink: `Verdict: REVIEW (exit 1)` with `REVIEW [dynamic_import]` and `REVIEW [unknown_sink]` findings. It is never reported as PASS.

Reachability mechanisms fixture (config key, env var default, helper function, plugin registry/class init) is PASS with four cited endpoints and excludes an unreachable endpoint in the same snapshot:

```bash
python3 gate.py check fixtures/reach
```

## Architecture

```text
fixtures/base, fixtures/pr  +  entry_manifest.json  +  policy/credential_policy.json
        |                              |                        |
        v                              v                        v
  Python ast parser            declared entries          URL regex rules
        |                              |                        |
        +-------------+----------------+                        |
                      v                                         |
        reachability traversal (passport_gate/analyzer.py)      |
        - imports/aliases, calls, methods, class __init__       |
        - dict/list config access, env reads, plugin registry   |
        - external sink calls and plugin egress methods         |
        - UNKNOWN findings for dynamic/unresolved constructs    |
                      |                                         |
                      v                                         |
        paths with file:line at every hop <---------------------+
                      |
                      v
        diff + passport engine (passport_gate/engine.py)
        - base vs PR path delta, per-entry passport
        - required vs declared credentials
        - minimal blocking cut sets and patch suggestions
        - deterministic sha256 digest
        - human text or machine JSON output
                      |
                      v
        smoke runner (passport_gate/smoke.py)
        - sanitized environment, local fixture, exit + stdout signature check
```

Key files:

- `gate.py`: CLI (`init`, `branches`, `compare`, `check`, `smoke`, `repair`, `demo`).
- `action.yml` and `tools/action.sh`: the GitHub Action. `passport_gate/report.py`: its Markdown report.
- `passport_gate/repair.py`: the propose, check, retry loop and the rules a fix must meet.
- `ai_client.py`: the only file that calls a network service.
- `docs/index.html`: the demo page. `tools/build_site.py` rebuilds its data.
- `passport_gate/analyzer.py`: AST loader, abstract value/provenance tracking, reachability traversal, sink and UNKNOWN findings.
- `passport_gate/policy.py`: offline URL regex policy loader and classifier.
- `passport_gate/engine.py`: passport, delta, cut sets, suggestions, digest, and text rendering.
- `passport_gate/smoke.py`: credential-free smoke runner.
- `policy/credential_policy.json`: URL rule list and default class. Classes are `local`, `free-public`, `credential-required`, `paid`, `private-account`. Rules map URLs to a credential class name such as `webhook_signing`.
- `fixtures/`: base, PR, declared/removed/benign variants, reachability fixtures, and negative fixtures.
- `tests/test_gate.py`: offline acceptance tests. `tests/test_runtime_choice.py`: routes hidden behind ordinary Python. `tests/test_action.py`: the report, `init` and the Action.

## Supported Python subset

The analyzer is intentionally **subset-scoped static analysis** for the demonstrated Python/config/env subset:

- Function and method calls, including relative/absolute imports and aliases.
- Module-level constants, literals, nested dict/list constants, `CONFIG["key"]` / `CONFIG.get("key", default)` lookups, list indexes, string concatenation and simple f-strings/formats.
- Environment reads via `os.getenv("X", default)`, `os.environ.get("X", default)`, and `from os import getenv`; defaults are resolved with the read's `file:line`. `os.environ["X"]` without a static default becomes an unknown value; passing it to a modeled sink produces `UNKNOWN/REVIEW`.
- Helper functions returning constants or URLs or performing sink calls; call hops cite the call site and target definition, including returned-value helper hops.
- Plugin registry dicts (`REGISTRY = {"name": PluginClass}`) resolved through config keys, simple class initialization (`__init__` traversal and simple instance attributes), and instance method calls. Local methods named `fetch`, `send`, `deliver`, `post`, `put`, `request`, `dispatch`, or `upload` are treated as egress boundaries: a URL argument records an endpoint edge.
- Modeled network sinks: `urllib.request.Request`, `urllib.request.urlopen`, `requests.*`, `httpx.*`, `http.client.HTTPConnection/HTTPSConnection`, `socket.create_connection`, and `urllib.parse.urljoin` for static URL joining. `requests.request` and `httpx.request` resolve the method and URL from positional or keyword arguments. Statically unreachable short-circuit operands are not evaluated; operands to the right of an ambiguous boolean operand are still analyzed for reachable sink and dynamic findings, while the boolean value itself remains unknown (`REVIEW`).
- Dynamic constructs reachable from an entry: `importlib.import_module`, `__import__`, `eval`, `exec`, `compile`, dynamic `getattr`, `subprocess.*`, `os.system`/`os.popen` produce visible `UNKNOWN/REVIEW` findings and a `REVIEW` verdict (exit 1), never PASS.
- Unknown URL arguments to modeled sinks or egress methods also produce `UNKNOWN/REVIEW`.

## Limitations and scope statement

This is **not a complete security analysis or a soundness guarantee**. It is supported-subset static analysis whose purpose is to make diff-scoped reachability and credential declarations auditable and repeatable. Concretely:

- Python only. JavaScript/TypeScript/Go analyzers and non-Python config file formats (external JSON/YAML/TOML runtime configs) are out of scope; only Python dict/list config constants and environment defaults are resolved.
- Dynamic behavior (reflection, `eval`, arbitrary runtime code, dynamic imports, metaprogramming, C extensions, external packages with runtime callbacks) is not resolved. Reachable constructs are reported as `UNKNOWN/REVIEW` instead of safe. Unreachable code is not analyzed for endpoints.
- URLs are reported when a statically resolved URL value flows to a modeled sink or egress method. A URL literal that never flows to a modeled sink is not reported; scheduler/task queues, message brokers, database drivers, and custom SDKs not in the modeled sink list are not recognized unless their HTTP call lands on a modeled sink.
- Complex descriptors/properties, multiple-inheritance order, asynchronous scheduling semantics, concurrency, and inter-module mutable state beyond simple top-level assignments are not modeled. Branch and boolean conditions are resolved only when statically constant; ambiguous branch values, ambiguous boolean expressions, and branch-return values become unknown; an unknown address passed to a sink is reported as `UNKNOWN/REVIEW` (known gaps are listed below). Multiple call sites to the same helper are tracked separately, and a minimal cut set that removes call edges must cover every route.
- When code picks a function, method or registry entry at runtime, the gate follows every option it can see (conditional expressions, `if`/`else`, `match`, `except`, `and`/`or`, returned functions, runtime keys). It does not check which options can happen together, so it may stop a route that never runs. It also follows tools listed by a decorator or kept in lists, dictionaries and classes, and entry arguments other than their defaults. `tests/test_runtime_choice.py` lists the patterns covered.
- Functions handed to library code (`map`, `functools.partial`, `threading.Thread`, a thread pool) are assumed to be called. Decorators, generators, properties, `with` and `for` special methods, and code that runs on import are followed too.
- Clients for other services (such as `boto3`, `smtplib` and the OpenAI and Anthropic SDKs) and any package the gate does not know are sent to a person, because the address is inside the library. `passport_gate/packages.py` lists the ones it trusts to work locally.
- An environment variable's default is only a guess, so the gate follows both sides of a check on it. If the start of an address is fixed, the route is named with `...` for the rest.
- An entry point that branches too much to follow is sent to a person.
- Known gaps: a call whose target is entirely unknown and receives no address, methods on values the gate cannot identify, and functions stored in ways the gate does not track. Some parts of Python's standard library and of the trusted packages can also open a connection in a way the gate does not model. These can still give `PASS`, so review them by hand.
- URL classification is offline and policy-based (`policy/credential_policy.json`). It does not probe the network, validate credentials, or discover paid endpoints at runtime.
- The smoke runner executes only the command declared in the manifest, with a sanitized environment and local bundled fixtures. It validates exit code and stdout signature; it is a credential-free determinism check, not a dynamic security sandbox.
- Authoritative semantics come from the source snapshot and policy; the gate never claims completeness beyond these supported patterns.

## Fixtures and validation notes

- `fixtures/base`: synthetic Harbor Ops Agent snapshot. `release.notes` reaches only the free-public GitHub API URL `https://api.github.com/repos/harbor-ops/agent/issues`; `smoke.triage` is the credential-free smoke entry. No webhook path exists in base.
- `fixtures/pr`: adds `release.publish` -> `save` -> `summarize` -> `DispatchPlugin.fetch` -> `https://hooks.summarize.example/v1/dispatch` (literal at `agent/config.py:8`) with `declared_credentials: []`. It deliberately adds a real interprocedural path.
- `fixtures/pr-switch`: same PR, but the webhook call is chosen at runtime by an environment variable; still BLOCK.
- `fixtures/real-airlock`: Python files from a real commit, unchanged. `SOURCE.md` says where they come from.
- `fixtures/own-code`: the sample file behind "Your own code" on the demo page.
- `fixtures/pr-declared`: same PR with `webhook_signing` declared for `release.publish`; PASS with its own digest.
- `fixtures/pr-removed`: same PR with the `summarize` call removed from `save` (the webhook literal remains in unreachable code); PASS with its own digest and empty delta against base.
- `fixtures/pr-benign`: base plus a benign helper and release-string change; PASS with empty delta.
- `fixtures/reach`: four endpoints reached through config key, env var default, helper function, and plugin registry/class init; all hops cite `file:line`. `unused_debug_probe` contains an unreachable endpoint and is not reported.
- `fixtures/reach-unknown`: reachable dynamic import and unresolved env-only callback sink; `REVIEW`, exit 1.
- `fixtures/neg-parse-error`, `fixtures/neg-missing-manifest`: fail-closed `ERROR`, exit 2.

## What is mocked, stubbed, or unfinished

- The base/PR snapshots are hand-authored synthetic fixtures (`.example` domains, local JSON ticket fixture). They are not real production repositories, apart from `fixtures/real-airlock`. The analyzer itself is real code that parses and reasons over those files; nothing in the gate output is hardcoded to fixture names.
- The `DispatchPlugin.fetch` body in the fixture is a minimal local stub; the analyzer treats plugin egress methods as sinks, so the endpoint edge is detected from the call and URL literal. No fixture executes network code during analysis or smoke.
- The smoke entry really runs (`python3 -B -m agent.smoke`), reads `agent/smoke_fixtures/tickets.json`, computes a hash digest, and fails if the fixture or output signature changes. It is offline by construction.
- The demo page replays recorded model replies. The gate's checks on them are live.
- The GitHub Action is tested against a temporary git repository, and the `checks` workflow runs it on GitHub against two bundled examples. It has not been used on a real team's pull requests yet.
- The video (`docs/demo.mp4`) shows the real page and real output. The voice and face are the author's, and AI tools helped script and edit it. `docs/demo.srt` has subtitles.
