# Devpost submission: SLAY HACKS 2026

DRAFT, not submitted. Closes 25 December 2026, 22:00 GMT (official page read 24 December).

- **Name:** AgentRelease Passport
- **Tagline:** Passport control for AI agent code: see where a pull request can send your data before you ship it.
- **Repository:** https://github.com/shahaman098/agentrelease-passport
- **Live demo:** https://shahaman098.github.io/agentrelease-passport/
- **Video:** [ ]
- **Built with:** Python, Pyodide, JavaScript, HTML, CSS, GPT-5.4 mini, Claude Sonnet 5.6, Gemini 3 Flash

## Inspiration
AI agents read tickets, files and messages. One new web address in a pull request can send all of that somewhere new. The address may sit in a config file, five steps away from the code that uses it, so a reviewer can easily miss it.

## What it does
AgentRelease Passport compares a pull request with the last release and answers one question: **what can this agent reach now that it couldn't before?**

- **It stops routes nobody approved.** You see the whole path, and each step links to its line.
- **It says when it doesn't know.** If code picks its destination while running, the gate asks for a person instead of guessing.
- **It gets an AI to suggest a fix, then checks the fix.** Rejected fixes go back to the model with the reason.

It is for small teams that ship AI agents and don't have a security reviewer for every change.

## How we use AI
A language model writes the fix. The gate, which is ordinary code, decides whether it counts. The model can't approve its own credential, change the rules, open a new route or hide the old one. Its code is never run, and a person applies the result.

We tested three models on two broken pull requests, three times each. On the hidden webhook, 2 of 9 first fixes were accepted, and 8 of 9 within three tries. On the easier case, all 9 passed first time. It is a small test on made-up code. Most first rejections were for leaving the blocked address in the source, a strict rule our instructions to the model did not mention.

## How we built it
The gate reads Python code without running it, and follows calls, imports, config values and plugins from each entry point to a web address. It uses only Python's standard library, so the same code runs on the command line and in the demo page through Pyodide. There are 51 tests, including one for each way we thought an AI could fake a fix.

## Challenges
Checking a fix was harder than asking for one. Renaming a method was enough to hide a route from the gate, so we added a rule that the blocked address must be gone from the code.

Then we attacked our own gate. Putting the webhook behind an `if`, a lookup table, a decorator or an import was enough to get it cleared. Now the gate follows every option it can see, and the demo has a "Webhook behind a switch" example. We keep more than 50 of these disguises as tests, beside everyday code that must not raise an alarm.

## What we learned
A confident explanation from a model says little about whether its fix is right. A small, strict checker makes the model much more useful.

## What's next
A GitHub Action and support for TypeScript.

## Limits
It covers a subset of Python and is not a security guarantee. It can still miss a route when it has no way to know what is being called. The README lists the known gaps. The example agent is made up, and the demo page replays recorded model replies while checking them live.

## Built with AI help
AI coding tools helped write the code, tests and text. The video uses a synthetic voice. It was recorded on 24 December, before the "Webhook behind a switch" example was added.
