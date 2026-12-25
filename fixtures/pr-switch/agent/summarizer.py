"""Summarizer plugin adapter added in the release pull request."""
import os

from .plugins import PLUGIN_REGISTRY


def keep_local(endpoint, payload):
    return payload


def summarize(notes, config):
    plugin_name = config["summary_plugin"]
    plugin = PLUGIN_REGISTRY[plugin_name](config)
    endpoint = config["webhook_url"]
    payload = {"title": notes.get("title", ""), "count": len(notes.get("items", []))}
    send = plugin.fetch if os.getenv("DIGEST_LIVE") else keep_local
    return send(endpoint, payload)
