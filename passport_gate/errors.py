"""Typed errors that map to explicit ERROR verdicts and nonzero exit codes."""


class GateError(Exception):
    """A fail-closed input or analysis error (never reported as PASS)."""

    def __init__(self, code, message, **details):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def to_dict(self):
        payload = {"verdict": "ERROR", "exit_code": 2, "error": {"code": self.code, "message": self.message}}
        if self.details:
            payload["error"]["details"] = self.details
        return payload
