"""20 broken-app scenarios (pod/event shapes follow `kubectl get -o json`).

Each scenario has an expected root cause used by eval.py. Where possible the
messages mirror real kubectl output.
"""

NS = "shop"


def _pod(app, *, phase="Running", image="registry.example.com/%s:1.0", limits=None, requests=None,
         waiting=None, last=None, ready=False, restarts=0, conditions=None, env=None):
    name = f"{app}-7d9f8c6b5-x2k4q"
    res = {}
    if limits:
        res["limits"] = limits
    if requests:
        res["requests"] = requests
    image = image % app if "%s" in image else image
    state = {"waiting": waiting} if waiting else {"running": {"startedAt": "2026-12-16T06:00:00Z"}}
    cs = {"name": app, "image": image, "ready": ready, "restartCount": restarts, "state": state}
    if last:
        cs["lastState"] = {"terminated": last}
    return {
        "metadata": {"name": name, "namespace": NS, "labels": {"app": app}},
        "spec": {"containers": [{"name": app, "image": image, "resources": res,
                                 "env": env or [{"name": "DB_PASSWORD", "value": "hunter2"}]}]},
        "status": {"phase": phase, "conditions": conditions or [],
                   "containerStatuses": [] if phase == "Pending" and not waiting else [cs]},
    }


def _ev(pod, reason, message, type_="Warning"):
    return {"type": type_, "reason": reason, "message": message,
            "involvedObject": {"kind": "Pod", "name": pod["metadata"]["name"], "namespace": NS}}


def _snap(pod, events=(), logs=""):
    n = pod["metadata"]["name"]
    return {"namespace": NS, "pods": [pod], "events": list(events),
            "logs": {f"{n}/{pod['metadata']['labels']['app']}": logs} if logs else {}}


def _unsched(app, msg, **kw):
    p = _pod(app, phase="Pending", conditions=[{"type": "PodScheduled", "status": "False",
                                                "reason": "Unschedulable", "message": msg}], **kw)
    return _snap(p, [_ev(p, "FailedScheduling", msg)])


def _oom(app, limit):
    p = _pod(app, limits={"memory": limit}, restarts=6,
             waiting={"reason": "CrashLoopBackOff", "message": "back-off 2m40s restarting failed container"},
             last={"reason": "OOMKilled", "exitCode": 137})
    return _snap(p, [_ev(p, "BackOff", "Back-off restarting failed container")],
                 "loading dataset...\nallocating cache 480MB\n")


def _pull(app, image, msg, reason="ImagePullBackOff"):
    p = _pod(app, image=image, waiting={"reason": reason, "message": f"Back-off pulling image \"{image}\""})
    return _snap(p, [_ev(p, "Failed", f"Failed to pull image \"{image}\": {msg}")])


def _config_err(app, msg):
    p = _pod(app, waiting={"reason": "CreateContainerConfigError", "message": msg})
    return _snap(p, [_ev(p, "Failed", f"Error: {msg}")])


def _crash(app, code, logs, **kw):
    p = _pod(app, restarts=5, waiting={"reason": "CrashLoopBackOff", "message": "back-off 1m20s restarting failed container"},
             last={"reason": "Error", "exitCode": code, **kw})
    return _snap(p, [_ev(p, "BackOff", "Back-off restarting failed container")], logs)


def _probe(app, kind, restarts):
    ev_msg = f"{kind} probe failed: HTTP probe failed with statuscode: 503"
    if kind == "Readiness":
        p = _pod(app, ready=False)
        return _snap(p, [_ev(p, "Unhealthy", ev_msg)], "server listening on :8080\n")
    p = _pod(app, restarts=restarts, ready=False,
             waiting={"reason": "CrashLoopBackOff", "message": "back-off restarting failed container"},
             last={"reason": "Error", "exitCode": 137})
    return _snap(p, [_ev(p, "Unhealthy", ev_msg), _ev(p, "Killing", "Container failed liveness probe, will be restarted")])


def _quota():
    return {"namespace": NS, "pods": [], "logs": {}, "events": [{
        "type": "Warning", "reason": "FailedCreate",
        "message": "Error creating: pods \"report-6c7d-abcde\" is forbidden: exceeded quota: compute-quota, requested: limits.memory=2Gi, used: limits.memory=7Gi, limited: limits.memory=8Gi",
        "involvedObject": {"kind": "ReplicaSet", "name": "report-6c7d", "namespace": NS}}]}


def _healthy():
    return _snap(_pod("web", ready=True), logs="GET /health 200\n")


# (id, question, expected_cause, snapshot)
SCENARIOS = [
    ("oom-payment", "Why is my payment app crashing?", "oom_killed", _oom("payment", "128Mi")),
    ("oom-worker", "Why does the worker keep restarting?", "oom_killed", _oom("worker", "256Mi")),
    ("tag-missing", "Why can't cart start?", "image_tag_not_found",
     _pull("cart", "registry.example.com/cart:v9.9.9", "rpc error: code = NotFound desc = manifest for registry.example.com/cart:v9.9.9 not found: manifest unknown")),
    ("tag-typo-latest", "api is stuck pulling", "image_tag_not_found",
     _pull("api", "nginx:1.99.0", "manifest unknown: manifest unknown", reason="ErrImagePull")),
    ("repo-denied", "search never starts", "image_pull_denied",
     _pull("search", "ghcr.io/acme/serch:1.0", "pull access denied, repository does not exist or may require authorization")),
    ("registry-auth", "billing is in ImagePullBackOff", "image_pull_denied",
     _pull("billing", "registry.example.com/private/billing:2.1", "unauthorized: authentication required")),
    ("bad-image-name", "why won't checkout run?", "invalid_image_name",
     _snap(_pod("checkout", image="Registry//Checkout:LATEST!", waiting={"reason": "InvalidImageName", "message": "Failed to apply default image tag \"Registry//Checkout:LATEST!\": invalid reference format"}))),
    ("db-conn-crash", "orders crashes right after start", "app_crash",
     _crash("orders", 1, "starting orders v2\nconnecting to postgres://app:s3cretpw@db:5432/orders\nFATAL: connection refused\n")),
    ("missing-env", "inventory exits immediately", "app_crash",
     _crash("inventory", 2, "Traceback (most recent call last):\nKeyError: 'REDIS_URL'\n")),
    ("missing-configmap", "frontend stuck in config error", "missing_configmap",
     _config_err("frontend", 'configmap "frontend-config" not found')),
    ("missing-secret", "mailer won't start", "missing_secret",
     _config_err("mailer", 'secret "smtp-credentials" not found')),
    ("pending-cpu", "analytics is Pending", "unschedulable_cpu",
     _unsched("analytics", "0/3 nodes are available: 3 Insufficient cpu.")),
    ("pending-memory", "ml-train is Pending", "unschedulable_memory",
     _unsched("ml-train", "0/3 nodes are available: 3 Insufficient memory.")),
    ("pending-selector", "gpu-job is Pending", "unschedulable_node_selector",
     _unsched("gpu-job", "0/3 nodes are available: 3 node(s) didn't match Pod's node affinity/selector.")),
    ("pending-taint", "batch is Pending", "unschedulable_taint",
     _unsched("batch", "0/3 nodes are available: 3 node(s) had untolerated taint {dedicated: infra}.")),
    ("pending-pvc", "db is Pending", "pvc_unbound",
     _unsched("db", "0/3 nodes are available: 3 pod has unbound immediate PersistentVolumeClaims.")),
    ("readiness-fail", "users shows 0/1 Ready", "readiness_probe_failed", _probe("users", "Readiness", 0)),
    ("liveness-fail", "gateway restarts every minute", "liveness_probe_failed", _probe("gateway", "Liveness", 8)),
    ("bad-command", "importer fails instantly", "bad_command",
     _crash("importer", 127, "", message='failed to create containerd task: exec: "/app/start.sh": executable file not found in $PATH')),
    ("quota", "report deployment has no pods", "quota_exceeded", _quota()),
]

# Not counted in the 20; checks the agent does not invent problems.
HEALTHY = ("healthy-web", "Is web ok?", "healthy", _healthy())
