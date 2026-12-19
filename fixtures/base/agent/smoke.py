"""Credential-free smoke entry for the Harbor Ops Agent."""
import hashlib
import json
import sys

from .entries import triage_entry


def main():
    results = triage_entry()
    payload = json.dumps(results, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    print(f"TRIAGE_SMOKE_OK tickets={len(results)} digest={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
