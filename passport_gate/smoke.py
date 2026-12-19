"""Offline smoke-test runner for declared credential-free entries."""
import os
import subprocess
import sys
from pathlib import Path

# Environment variables kept when running a smoke command. Everything else is
# removed so a passing smoke test proves the entry needs no credentials.
SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP")


def smoke_command_for(entry):
    smoke = entry.get("smoke") or {}
    command = smoke.get("command") or []
    return [str(part).replace("{python}", sys.executable) for part in command]


def sanitized_env():
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("LANG", "C.UTF-8")
    return env


def run_smoke(snapshot_dir, entry, timeout=20):
    smoke = entry.get("smoke")
    if not smoke:
        return None
    command_template = list(smoke["command"])
    command = smoke_command_for(entry)
    expected_exit = smoke["expected_exit"]
    expected_signature = smoke["expected_stdout_signature"]
    result = {
        "entry_id": entry["id"],
        "command": command_template,
        "expected_exit": expected_exit,
        "expected_stdout_signature": expected_signature,
        "ran": True,
        "ok": False,
        "exit_code": None,
        "stdout_signature": None,
        "stdout": "",
        "stderr": "",
        "error": None,
        "failure_reason": None,
    }
    try:
        completed = subprocess.run(
            command,
            cwd=str(Path(snapshot_dir).resolve()),
            env=sanitized_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        result["error"] = "smoke_timeout"
        result["failure_reason"] = f"smoke command timed out after {timeout}s"
        return result
    except OSError as exc:
        result["error"] = "smoke_launch_error"
        result["failure_reason"] = f"smoke command could not start: {exc}"
        return result

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    matched = next((line for line in lines if line == expected_signature), None)
    result["exit_code"] = completed.returncode
    result["stdout"] = stdout.strip()[:2000]
    result["stderr"] = stderr.strip()[:2000]
    result["stdout_signature"] = matched or (lines[-1] if lines else "")
    if completed.returncode != expected_exit:
        result["failure_reason"] = (
            f"smoke exit mismatch: expected {expected_exit}, got {completed.returncode}"
        )
        return result
    if matched is None:
        result["failure_reason"] = (
            f"smoke signature mismatch: expected '{expected_signature}', got '{result['stdout_signature']}'"
        )
        return result
    result["ok"] = True
    return result
