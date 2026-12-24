"""The only file that talks to the network: a client for any OpenAI-compatible API."""
import json
import os
import urllib.error
import urllib.request

from passport_gate.errors import GateError


def model_client(model=None, timeout=120):
    """An `ask` function for any OpenAI-compatible API, set up from environment variables."""
    key = os.environ.get("AI_API_KEY")
    base = os.environ.get("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = model or os.environ.get("AI_MODEL")
    if not key or not model:
        raise GateError("ai_not_configured", "Set AI_API_KEY and AI_MODEL (and AI_BASE_URL if you do not use OpenAI)")

    def ask(messages):
        request = urllib.request.Request(
            f"{base}/chat/completions",
            data=json.dumps({"model": model, "messages": messages}).encode("utf-8"),
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                     "User-Agent": "agentrelease-passport"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)["choices"][0]["message"]["content"]
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as exc:
            raise GateError("ai_request_failed", f"The model request failed: {exc}") from exc

    ask.model = model
    return ask
