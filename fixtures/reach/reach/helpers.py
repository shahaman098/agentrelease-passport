"""Helper functions reached from the declared entry."""
import urllib.request

from .settings import SETTINGS


def post_to_llm(payload):
    target = SETTINGS["llm"]["base_url"] + "/chat/completions"
    request = urllib.request.Request(target, data=payload, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def unused_debug_probe():
    return urllib.request.urlopen("https://hooks.summarize.example/v1/unused-debug", timeout=3)
