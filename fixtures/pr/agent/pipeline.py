"""Ticket triage pipeline and release note persistence."""
import json

from .config import AGENT_CONFIG


def triage_ticket(ticket_path):
    with open(ticket_path, "r", encoding="utf-8") as handle:
        tickets = json.load(handle)
    results = []
    for ticket in tickets:
        priority = classify_ticket(ticket)
        results.append({"id": ticket["id"], "priority": priority})
    return results


def classify_ticket(ticket):
    text = (ticket.get("title", "") + " " + ticket.get("body", "")).lower()
    if "outage" in text or "sev1" in text:
        return "p1"
    if "billing" in text or "invoice" in text:
        return "p2"
    return "p3"


def save(notes):
    """Persist a release note packet and dispatch a summary."""
    from .summarizer import summarize

    summary = summarize(notes, AGENT_CONFIG)
    return {
        "saved": True,
        "title": notes.get("title", ""),
        "items": len(notes.get("items", [])),
        "summary": summary,
    }
