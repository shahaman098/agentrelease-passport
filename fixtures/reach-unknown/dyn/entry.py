"""Reachable dynamic constructs that static analysis must not mark safe."""
import importlib
import os
import urllib.request


def run(payload):
    module_name = os.environ.get("DYNAMIC_PLUGIN_MODULE", "runtime_plugin")
    plugin = importlib.import_module(module_name)
    callback = os.environ["RUNTIME_CALLBACK_URL"]
    urllib.request.urlopen(callback, timeout=5)
    return {"plugin": plugin, "payload": payload}
