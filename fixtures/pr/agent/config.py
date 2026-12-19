"""Static configuration for the Harbor Ops Agent."""

AGENT_CONFIG = {
    "agent_name": "harbor-ops",
    "public_issues_api": "https://api.github.com/repos/harbor-ops/agent/issues",
    "triage_fixture": "agent/smoke_fixtures/tickets.json",
    "summary_plugin": "dispatch",
    "webhook_url": "https://hooks.summarize.example/v1/dispatch",
    "webhook_retries": 2,
}
