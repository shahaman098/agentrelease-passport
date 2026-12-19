"""Offline URL classification policy loader."""
import hashlib
import json
import re
from pathlib import Path

from .errors import GateError

VALID_CLASSES = {"local", "free-public", "credential-required", "paid", "private-account"}


class Policy:
    def __init__(self, raw, path, sha256):
        self.raw = raw
        self.path = str(path)
        self.sha256 = sha256
        self.default = raw["default"]
        self.rules = [(rule, re.compile(rule["match"])) for rule in raw["rules"]]

    def classify(self, url):
        for rule, pattern in self.rules:
            if pattern.search(url):
                return {
                    "class": rule["class"],
                    "credential": rule.get("credential"),
                    "rule_id": rule.get("id", rule["match"]),
                }
        return {
            "class": self.default["class"],
            "credential": self.default.get("credential"),
            "rule_id": "default",
        }


def _validate_bucket(bucket, where):
    if not isinstance(bucket, dict):
        raise GateError("policy_invalid", f"{where} must be an object")
    if bucket.get("class") not in VALID_CLASSES:
        raise GateError("policy_invalid", f"{where}.class must be one of {sorted(VALID_CLASSES)}")
    cred = bucket.get("credential")
    if bucket["class"] in ("local", "free-public"):
        if cred not in (None, ""):
            raise GateError("policy_invalid", f"{where} class {bucket['class']} cannot require a credential")
    elif not isinstance(cred, str) or not cred.strip():
        raise GateError("policy_invalid", f"{where} class {bucket['class']} must name a credential class")


def load_policy(path):
    policy_path = Path(path)
    if not policy_path.is_file():
        raise GateError("policy_missing", f"Credential policy not found: {path}")
    raw_bytes = policy_path.read_bytes()
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise GateError("policy_invalid", f"Credential policy is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise GateError("policy_invalid", "Credential policy root must be an object")
    if not isinstance(raw.get("rules"), list) or not raw["rules"]:
        raise GateError("policy_invalid", "Credential policy needs a non-empty rules list")
    _validate_bucket(raw.get("default"), "default")
    for index, rule in enumerate(raw["rules"]):
        if not isinstance(rule, dict) or not isinstance(rule.get("match"), str):
            raise GateError("policy_invalid", f"rules[{index}] needs a string match regex")
        try:
            re.compile(rule["match"])
        except re.error as exc:
            raise GateError("policy_invalid", f"rules[{index}] has an invalid regex: {exc}") from exc
        _validate_bucket(rule, f"rules[{index}]")
    sha = hashlib.sha256(raw_bytes).hexdigest()
    return Policy(raw, path, sha)
