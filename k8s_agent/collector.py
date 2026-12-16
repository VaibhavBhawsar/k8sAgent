"""Read-only data collection.

Every kubectl call goes through `_run_readonly`, which only allows the verbs
`get` and `logs` on an allowlist of resource kinds. Secrets are not on the list.
"""
import json
import subprocess

ALLOWED_VERBS = {"get", "logs"}
ALLOWED_KINDS = {"pods", "events", "deployments", "replicasets", "persistentvolumeclaims"}


class ForbiddenCommand(Exception):
    pass


def _run_readonly(args: list[str]) -> str:
    if not args or args[0] not in ALLOWED_VERBS:
        raise ForbiddenCommand(f"verb not allowed: {args[:1]}")
    if args[0] == "get" and (len(args) < 2 or args[1].split("/")[0] not in ALLOWED_KINDS):
        raise ForbiddenCommand(f"resource kind not allowed: {args[1:2]}")
    out = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "kubectl failed")
    return out.stdout


def collect_live(namespace: str, app: str | None = None, tail: int = 50) -> dict:
    """Snapshot pods, events and recent logs for a namespace (optionally one app label)."""
    sel = ["-l", f"app={app}"] if app else []
    pods = json.loads(_run_readonly(["get", "pods", "-n", namespace, "-o", "json", *sel]))["items"]
    events = json.loads(_run_readonly(["get", "events", "-n", namespace, "-o", "json"]))["items"]
    names = {p["metadata"]["name"] for p in pods}
    events = [e for e in events if e.get("involvedObject", {}).get("name", "") .startswith(tuple(names) or ("",))
              or e.get("involvedObject", {}).get("kind") in ("ReplicaSet", "Deployment")]
    logs = {}
    for pod in pods:
        name = pod["metadata"]["name"]
        for st in pod.get("status", {}).get("containerStatuses", []):
            started = st.get("state", {}).get("running") or st.get("lastState", {}).get("terminated")
            if not started:
                continue
            args = ["logs", name, "-c", st["name"], "-n", namespace, f"--tail={tail}"]
            if st.get("restartCount", 0) > 0:
                args.append("--previous")
            try:
                logs[f"{name}/{st['name']}"] = _run_readonly(args)
            except RuntimeError:
                pass
    return {"namespace": namespace, "pods": pods, "events": events, "logs": logs}
