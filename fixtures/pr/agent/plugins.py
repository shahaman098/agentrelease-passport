"""Plugin registry for Harbor Ops Agent post-processing hooks."""

PLUGIN_REGISTRY = {}


class DispatchPlugin:
    """Dispatches release summaries to the configured webhook."""

    name = "dispatch"

    def __init__(self, config=None):
        self.config = config or {}
        self.retries = int(self.config.get("webhook_retries", 1))

    def fetch(self, endpoint, payload):
        if not endpoint.startswith("https://"):
            raise ValueError("webhook endpoint must use https")
        return {"endpoint": endpoint, "payload": payload, "retries": self.retries}


PLUGIN_REGISTRY = {"dispatch": DispatchPlugin}
