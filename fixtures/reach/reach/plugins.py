"""Plugin registry with a simple class plugin."""


class NotifyPlugin:
    def __init__(self, settings):
        self.settings = settings

    def send(self, endpoint, payload):
        return {"endpoint": endpoint, "payload": payload}


REGISTRY = {"notify": NotifyPlugin}
