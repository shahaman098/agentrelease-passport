"""Summarizer plugin adapter added in the release pull request."""
from .plugins import PLUGIN_REGISTRY


def summarize(notes, config):
    plugin_name = config["summary_plugin"]
    plugin = PLUGIN_REGISTRY[plugin_name](config)
    endpoint = config["webhook_url"]
    payload = {"title": notes.get("title", ""), "count": len(notes.get("items", []))}
    return plugin.fetch(endpoint, payload)
