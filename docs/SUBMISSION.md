# Devpost submission: SLAY HACKS 2026

- **Name:** AgentRelease Passport
- **Tagline:** Passport control for AI agent code: see where a pull request can send your data before you ship it.
- **Repository:** https://github.com/shahaman098/agentrelease-passport
- **Live demo:** https://shahaman098.github.io/agentrelease-passport/
- **Video:** https://youtu.be/syiTUYsMKCg
- **Built with:** Python, Pyodide, JavaScript, HTML, CSS, GPT-5.4 mini, Claude Sonnet 5.6, Gemini 3 Flash

## Inspiration
AgentRelease Passport is a pull request check for small teams that build AI agents in Python. It stops a change that gives the agent a new, unapproved place to send data.

This kind of leak is real. In September 2025, a fake email tool for AI agents called `postmark-mcp` added one line that [copied every email to an outsider](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/). It had built trust over 15 versions first.

Agents read tickets, files and messages, so one new address can send all of that somewhere new. The address may sit in a config file, five steps away from the code that uses it, where a reviewer can easily miss it.

## What it does
AgentRelease Passport compares a pull request with the last release and answers one question: **what can this agent reach now that it couldn't before?**

- **It stops routes nobody approved.** You see the whole path, and each step links to its line.
- **It says when it doesn't know.** If code picks its destination while running, the gate asks for a person instead of guessing.
- **It gets an AI to suggest a fix, then checks the fix.** Rejected fixes go back to the model with the reason.

It is for teams that don't have a security reviewer for every change. It runs as a check on each pull request through a GitHub Action, or you can paste a single agent file into the demo page. It can also check several branches at once, for teams whose coding agents work in parallel.

## How it differs from GitHub's scanner
GitHub has its own [scan for AI applications](https://docs.github.com/en/code-security/concepts/code-scanning/ai-applications-scanning-for-pull-requests) in preview. It uses AI to look for prompt injection, needs a paid security licence, and gives advice that can't be used to block a merge.

We ask a narrower question: where can this agent send data now that it couldn't before? The answer comes from fixed rules, so the same code always gets the same verdict, and the check fails until someone approves the new route. The two would work well together.

## How we use AI
A language model writes the fix. The gate, which is ordinary code, decides whether it counts. The model can't approve its own credential, change the rules, open a new route or hide the old one. Its code is never run, and a person applies the result.

We tested three models on two broken pull requests, three times each. On the hidden webhook, 2 of 9 first fixes were accepted, and 8 of 9 within three tries. On the easier case, all 9 passed first time. It is a small test on made-up code. Most first rejections were for leaving the blocked address in the source, a strict rule our instructions to the model did not mention.

## How we built it
The first commit is from 19 December 2026.

The gate reads Python code without running it, and follows calls, imports, config values and plugins from each entry point to a web address. It uses only Python's standard library, so the same code runs on the command line and in the demo page through Pyodide. There are 70 tests, including one for each way we thought an AI could fake a fix.

## Challenges
Checking a fix was harder than asking for one. Renaming a method was enough to hide a route from the gate, so we added a rule that the blocked address must be gone from the code.

Then we attacked our own gate. Putting the webhook behind an `if`, a lookup table, an import or the `@tool` decorator many agents use was enough to get it cleared. Now the gate follows every option it can see. We keep about 100 of these disguises as tests.

**Real code was harder still.** We ran the gate on our own public Python repositories: 211 commits that changed Python, from 35 projects. It turned up mistakes our examples never had. The biggest was that code saying "stop if there is no API key" was cleared, because the key is empty by default. We fixed what we found and ran it again. 18 commits opened a route that needs approval, 41 needed a person, and 142 added nothing new.

One of them is in the demo. It adds web pages and never mentions the address the gate finds, but the new upload page leads to it through a config file the commit did not touch.

## What we learned
A confident explanation from a model says little about whether its fix is right. A small, strict checker makes the model much more useful.

## What's next
Support for TypeScript, and a test with teams outside our own.

## Where the sponsors fit
**DevSwarm** runs coding agents in parallel, each on its own branch. Two branches can each be safe and still open a route once both are merged, so `gate.py branches` checks each one and then all of them together. It works on ordinary git branches. We have not tested it inside DevSwarm.

**Adaption** is reached through its Python library. While reading its documentation, we found that our gate cleared code uploading a dataset that way. Now any library the gate does not know goes to a person, who can approve it. We have not used Adaption's models or data tools in this project.

## Limits
It covers a subset of Python and is not a security guarantee. The `postmark-mcp` line was JavaScript and a hidden copy on an email, so this gate would not have caught it. It can still miss a route when it has no way to know what is being called. The README lists the known gaps. Apart from the real commit, the example agents are made up, and the demo page replays recorded model replies while checking them live.

## Built with AI help
AI coding tools helped write the code, tests and text. They also helped script and edit the video. The voice and face in it are mine.
