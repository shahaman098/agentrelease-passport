"""Nested configuration values for the reachability fixture."""

SETTINGS = {
    "notification": {
        "config_endpoint": "https://hooks.summarize.example/v1/config-key",
        "plugin_name": "notify",
        "plugin_hook": "https://admin.internal.example/api/notify",
    },
    "llm": {
        "base_url": "https://api.openai.com/v1",
    },
}
