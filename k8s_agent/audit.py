"""Append-only audit log with a hash chain.

Every question, diagnosis, proposed fix, approval decision and command result is written as one
JSON line. Each line stores the SHA-256 of the previous line, so editing or deleting an earlier
entry is detected by `k8s-agent audit verify`. This is tamper-evident, not tamper-proof: someone
who can rewrite the whole file can rebuild the chain. Ship the log to a remote system for that.

Location: $K8S_AGENT_AUDIT_LOG or ~/.k8s-agent/audit.log (file mode 0600).
"""
import fcntl
import getpass
import hashlib
import json
import os
import time
from pathlib import Path

from .redact import redact_text

GENESIS = "0" * 64


def log_path() -> Path:
    return Path(os.environ.get("K8S_AGENT_AUDIT_LOG") or Path.home() / ".k8s-agent" / "audit.log")


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _clean(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    return value


def _digest(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _last_hash(f) -> str:
    f.seek(0)
    last = None
    for line in f:
        if line.strip():
            last = line
    return json.loads(last)["hash"] if last else GENESIS


def record(event: str, **fields) -> dict:
    path = log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "user": _user(), "event": event,
               **_clean(fields), "prev": _last_hash(f)}
        rec["hash"] = _digest(rec)
        f.seek(0, os.SEEK_END)
        f.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


_warned = False


def try_record(event: str, **fields) -> dict | None:
    """Like record(), but never raises. Used for read-only activity: warn once and carry on."""
    global _warned
    try:
        return record(event, **fields)
    except OSError as e:
        if not _warned:
            print(f"warning: audit log not writable ({e}); continuing without audit for read-only actions")
            _warned = True
        return None


def verify(path: Path | None = None) -> tuple[bool, int, str]:
    """Return (ok, entries_checked, message)."""
    path = path or log_path()
    if not path.exists():
        return True, 0, "no audit log yet"
    prev, n = GENESIS, 0
    for i, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, n, f"line {i}: not valid JSON"
        if rec.get("prev") != prev:
            return False, n, f"line {i}: chain broken (an earlier entry was changed or removed)"
        if rec.get("hash") != _digest(rec):
            return False, n, f"line {i}: entry was modified"
        prev, n = rec["hash"], n + 1
    return True, n, "chain intact"


def tail(n: int = 20) -> list[dict]:
    path = log_path()
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines()[-n:] if l.strip()]
