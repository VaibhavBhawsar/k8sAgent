"""Optional LLM explanation layer (Anthropic Messages API).

The model only receives the redacted snapshot and the rule-based findings as text.
It has no tools, so it cannot run commands. Fixes still go through fixer.py.
Set ANTHROPIC_API_KEY and K8S_AGENT_MODEL to enable it.
"""
import json
import os
import urllib.request

from .diagnose import Diagnosis
from .redact import redact_snapshot

SYSTEM = ("You are a Kubernetes troubleshooting assistant. Using only the data provided, "
          "answer the user's question in plain language: the likely cause, the evidence, and the fix. "
          "Do not invent facts that are not in the data. Values shown as <redacted> are intentionally hidden.")


def explain(question: str, snapshot: dict, findings: list[Diagnosis]) -> str | None:
    key, model = os.environ.get("ANTHROPIC_API_KEY"), os.environ.get("K8S_AGENT_MODEL")
    if not key or not model:
        return None
    safe = redact_snapshot(snapshot)
    payload = {
        "model": model,
        "max_tokens": 700,
        "system": SYSTEM,
        "messages": [{"role": "user", "content": json.dumps({
            "question": question,
            "rule_findings": [d.__dict__ | {"fix": d.fix.__dict__ if d.fix else None} for d in findings],
            "snapshot": safe,
        })[:60000]}],
    }
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=json.dumps(payload).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)["content"][0]["text"]
