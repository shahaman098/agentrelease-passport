"""Declared entry that reaches four endpoints through different indirections."""
import os
import urllib.request

from .helpers import post_to_llm
from .plugins import REGISTRY
from .settings import SETTINGS


def run(payload):
    config_endpoint = SETTINGS["notification"]["config_endpoint"]
    urllib.request.urlopen(config_endpoint, timeout=5).read()

    env_endpoint = os.getenv("REACH_ALERT_WEBHOOK", "https://hooks.slack.com/services/T1/B2/env-default")
    urllib.request.urlopen(env_endpoint, timeout=5).read()

    post_to_llm(payload)

    plugin_cls = REGISTRY[SETTINGS["notification"]["plugin_name"]]
    plugin = plugin_cls(SETTINGS)
    plugin.send(SETTINGS["notification"]["plugin_hook"], payload)
    return {"ok": True}
