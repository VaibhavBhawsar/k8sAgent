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


# Metadata that can hold a full copy of the manifest (including env values and commands).
_DROP_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration",)


def _scrub(obj):
    """Apply redact_text to every string anywhere in the structure."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _scrub(v) for k, v in obj.items()}
    return obj


def redact_snapshot(snapshot: dict) -> dict:
    """Return a copy that is safe to show or send to a model.

    - env values are replaced (names are kept); valueFrom references are dropped
    - last-applied-configuration and managedFields are dropped
    - every remaining string (commands, args, probes, events, logs) goes through redact_text
    """
    snap = copy.deepcopy(snapshot)
    for pod in snap.get("pods", []):
        meta = pod.get("metadata", {})
        meta.pop("managedFields", None)
        for key in _DROP_ANNOTATIONS:
            meta.get("annotations", {}).pop(key, None)
        spec = pod.get("spec", {})
        for c in spec.get("containers", []) + spec.get("initContainers", []):
            for env in c.get("env", []) or []:
                env["value"] = REDACTED
                env.pop("valueFrom", None)
    snap["pods"] = _scrub(snap.get("pods", []))
    snap["events"] = _scrub(snap.get("events", []))
    snap["logs"] = _scrub(snap.get("logs", {}))
    return snap
