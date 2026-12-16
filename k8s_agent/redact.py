"""Remove secrets from anything the diagnoser or an LLM is allowed to see."""
import copy
import re

REDACTED = "<redacted>"

_LOG_PATTERNS = [
    # key=value / key: value for sensitive-looking keys
    re.compile(r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)[\w.-]*)(\s*[=:]\s*)((?:bearer\s+|basic\s+)?\S+)"),
    # Authorization: Bearer xxx
    re.compile(r"(?i)\b(bearer)(\s+)([A-Za-z0-9._~+/=-]{8,})"),
    # AWS access key id
    re.compile(r"\b(AKIA|ASIA)([0-9A-Z]{16})\b"),
    # user:pass@host in URLs
    re.compile(r"(?i)(\w+://[^:/\s]+:)([^@\s]+)(@)"),
]


def redact_text(text: str) -> str:
    if not text:
        return text
    text = _LOG_PATTERNS[0].sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _LOG_PATTERNS[1].sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _LOG_PATTERNS[2].sub(REDACTED, text)
    text = _LOG_PATTERNS[3].sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}", text)
    return text


def redact_snapshot(snapshot: dict) -> dict:
    """Return a copy with env values, logs and event messages scrubbed."""
    snap = copy.deepcopy(snapshot)
    for pod in snap.get("pods", []):
        spec = pod.get("spec", {})
        for c in spec.get("containers", []) + spec.get("initContainers", []):
            for env in c.get("env", []) or []:
                # keep the variable name, drop the value and any secretKeyRef detail
                env["value"] = REDACTED
                env.pop("valueFrom", None)
    for ev in snap.get("events", []):
        ev["message"] = redact_text(ev.get("message", ""))
    snap["logs"] = {k: redact_text(v) for k, v in snap.get("logs", {}).items()}
    return snap
