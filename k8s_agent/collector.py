"""Read-only data collection.

Every kubectl call goes through `_run_readonly`, which only allows the verbs
`get` and `logs` on an allowlist of resource kinds. Secrets are not on the list.

Set K8S_AGENT_READER_SA=<namespace>:<serviceaccount> (or pass reader_sa) to run all reads
as that ServiceAccount via kubectl impersonation. See deploy/rbac/.
"""
import json
import os
import subprocess

ALLOWED_VERBS = {"get", "logs"}
ALLOWED_KINDS = {"pods", "events", "deployments", "replicasets", "persistentvolumeclaims"}


class ForbiddenCommand(Exception):
    pass


def impersonation_args(sa: str | None) -> list[str]:
    """'ns:name' -> ['--as=system:serviceaccount:ns:name']"""
    return [f"--as=system:serviceaccount:{sa}"] if sa else []


def _run_readonly(args: list[str], reader_sa: str | None = None) -> str:
    if not args or args[0] not in ALLOWED_VERBS:
        raise ForbiddenCommand(f"verb not allowed: {args[:1]}")
    if args[0] == "get" and (len(args) < 2 or args[1].split("/")[0] not in ALLOWED_KINDS):
        raise ForbiddenCommand(f"resource kind not allowed: {args[1:2]}")
    sa = reader_sa or os.environ.get("K8S_AGENT_READER_SA")
    out = subprocess.run(["kubectl", *impersonation_args(sa), *args], capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "kubectl failed")
    return out.stdout


def current_namespace() -> str:
    try:
        out = subprocess.run(["kubectl", "config", "view", "--minify", "-o", "jsonpath={..namespace}"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        return out or "default"
    except (OSError, subprocess.SubprocessError):
        return "default"


def current_context() -> str:
    try:
        return subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True,
                              timeout=10).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _ns_args(namespace: str | None) -> list[str]:
    return ["-A"] if namespace is None else ["-n", namespace]


def list_apps(namespace: str | None, reader_sa: str | None = None) -> list[dict]:
    """Return [{'name': pod name, 'namespace': ns, 'labels': {...}}] for matching a question to a pod."""
    pods = json.loads(_run_readonly(["get", "pods", *_ns_args(namespace), "-o", "json"], reader_sa))["items"]
    return [{"name": p["metadata"]["name"], "namespace": p["metadata"]["namespace"],
             "labels": p["metadata"].get("labels", {})} for p in pods]


def collect_live(namespace: str | None, app: str | None = None, tail: int = 50, reader_sa: str | None = None) -> dict:
    """Snapshot pods, events and recent logs. namespace=None means all namespaces."""
    sel = ["-l", f"app={app}"] if app else []
    pods = json.loads(_run_readonly(["get", "pods", *_ns_args(namespace), "-o", "json", *sel], reader_sa))["items"]
    events = json.loads(_run_readonly(["get", "events", *_ns_args(namespace), "-o", "json"], reader_sa))["items"]
    names = {p["metadata"]["name"] for p in pods}
    events = [e for e in events
              if e.get("involvedObject", {}).get("name") in names
              or (not app and e.get("involvedObject", {}).get("kind") in ("ReplicaSet", "Deployment"))
              or (app and e.get("involvedObject", {}).get("name", "").startswith(f"{app}-"))]
    logs = {}
    for pod in pods:
        name, ns = pod["metadata"]["name"], pod["metadata"]["namespace"]
        for st in pod.get("status", {}).get("containerStatuses", []):
            started = st.get("state", {}).get("running") or st.get("lastState", {}).get("terminated")
            if not started:
                continue
            args = ["logs", name, "-c", st["name"], "-n", ns, f"--tail={tail}"]
            if st.get("restartCount", 0) > 0:
                args.append("--previous")
            try:
                text = _run_readonly(args, reader_sa)
            except RuntimeError:
                continue
            if text.startswith("unable to retrieve container logs"):  # kubectl error text, not app output
                continue
            logs[f"{name}/{st['name']}"] = text
    return {"namespace": namespace or "*", "pods": pods, "events": events, "logs": logs}
