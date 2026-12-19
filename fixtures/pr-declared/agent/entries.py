"""Declared entry points for the Harbor Ops Agent."""
from .clients import list_public_issues
from .config import AGENT_CONFIG
from .pipeline import triage_ticket


def triage_entry(ticket_path=None):
    fixture_path = ticket_path or AGENT_CONFIG["triage_fixture"]
    return triage_ticket(fixture_path)


def release_entry():
    issues = list_public_issues(AGENT_CONFIG["public_issues_api"])
    return {"issues_fetched": len(issues)}


def publish_entry():
    from .pipeline import save

    notes = {"title": "Weekly ops digest", "items": ["OPS-101", "OPS-102"]}
    return save(notes)
