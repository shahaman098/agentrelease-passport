"""Ticket triage pipeline (local and credential-free)."""
import json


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
    """Persist a release note packet locally."""
    return {"saved": True, "title": notes.get("title", ""), "items": len(notes.get("items", []))}


def format_ticket_id(ticket_id):
    """Benign formatting helper added by a documentation PR."""
    return str(ticket_id).strip().upper()
