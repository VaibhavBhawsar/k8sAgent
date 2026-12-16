"""Real broken workloads for a live cluster (kind). Used by `python -m k8s_agent.live_eval`.

Objects are plain dicts; `kubectl apply -f -` accepts JSON. Each scenario names the cause
the agent should report, and any secret strings that must never appear in redacted output.
"""

NS = "shop"
NS_QUOTA = "shop-quota"

BUSYBOX = "busybox:1.36"
NGINX = "nginx:1.27-alpine"
PYTHON = "python:3.12-alpine"


def _deployment(name, ns=NS, image=NGINX, *, command=None, resources=None, env=None, env_from=None,
                node_selector=None, readiness=None, liveness=None, volume_pvc=None):
    c = {"name": name, "image": image}
    if command:
        c["command"] = command
    c["resources"] = resources or {"requests": {"cpu": "10m", "memory": "16Mi"}}
    if env:
        c["env"] = env
    if env_from:
        c["envFrom"] = env_from
    if readiness:
        c["readinessProbe"] = readiness
    if liveness:
        c["livenessProbe"] = liveness
    spec = {"containers": [c]}
    if node_selector:
        spec["nodeSelector"] = node_selector
    if volume_pvc:
        c["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        spec["volumes"] = [{"name": "data", "persistentVolumeClaim": {"claimName": volume_pvc}}]
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": {"app": name}}, "spec": spec}}}


def _sh(script):
    return ["sh", "-c", script]


def _http_probe(path, **kw):
    return {"httpGet": {"path": path, "port": 80}, "initialDelaySeconds": 1, "periodSeconds": 2,
            "failureThreshold": kw.pop("failureThreshold", 3), **kw}


def _alloc(mb):
    return ["python", "-c", f"import time; a=b'a'*({mb}*1024*1024); time.sleep(600)"]


def _s(name, expected, objects, **kw):
    return {"name": name, "app": name, "namespace": kw.pop("namespace", NS), "expected": expected,
            "objects": objects, "secrets": kw.pop("secrets", []), **kw}


LIVE_SCENARIOS = [
    _s("oom-payment", "oom_killed", [_deployment("oom-payment", image=PYTHON, command=_alloc(300),
       resources={"limits": {"memory": "64Mi"}, "requests": {"memory": "32Mi"}})]),
    _s("oom-worker", "oom_killed", [_deployment("oom-worker", image=PYTHON, command=_alloc(200),
       resources={"limits": {"memory": "32Mi"}, "requests": {"memory": "16Mi"}})]),
    _s("tag-missing", "image_tag_not_found", [_deployment("tag-missing", image="nginx:1.99.99-k8sagent")]),
    _s("tag-typo", "image_tag_not_found", [_deployment("tag-typo", image="busybox:no-such-tag-k8sagent")]),
    _s("repo-denied", "image_pull_denied", [_deployment("repo-denied", image="ghcr.io/k8sagent-nonexistent/serch:1.0")]),
    _s("registry-auth", "image_pull_denied", [_deployment("registry-auth", image="docker.io/k8sagent-private/billing:2.1")]),
    _s("bad-image-name", "invalid_image_name", [_deployment("bad-image-name", image="Nginx//BAD:LATEST!")]),
    _s("db-conn-crash", "app_crash", [_deployment("db-conn-crash", image=BUSYBOX,
       command=_sh('echo "starting orders"; echo "connecting to postgres://app:s3cretpw@db:5432/orders"; echo "FATAL: connection refused"; exit 1'),
       env=[{"name": "DB_PASSWORD", "value": "hunter2"}])], secrets=["hunter2", "s3cretpw"]),
    _s("missing-env", "app_crash", [_deployment("missing-env", image=BUSYBOX,
       command=_sh('echo "Traceback (most recent call last):"; echo "KeyError: REDIS_URL"; exit 2'))]),
    _s("missing-configmap", "missing_configmap", [_deployment("missing-configmap",
       env_from=[{"configMapRef": {"name": "frontend-config"}}])]),
    _s("missing-secret", "missing_secret", [_deployment("missing-secret",
       env=[{"name": "SMTP_PASS", "valueFrom": {"secretKeyRef": {"name": "smtp-credentials", "key": "password"}}}])]),
    _s("pending-cpu", "unschedulable_cpu", [_deployment("pending-cpu", resources={"requests": {"cpu": "1000"}})]),
    _s("pending-memory", "unschedulable_memory", [_deployment("pending-memory", resources={"requests": {"memory": "1000Gi"}})]),
    _s("pending-selector", "unschedulable_node_selector", [_deployment("pending-selector", node_selector={"disktype": "nonexistent"})]),
    _s("pending-pvc", "pvc_unbound", [
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "pending-pvc-data", "namespace": NS},
         "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "no-such-class", "resources": {"requests": {"storage": "1Gi"}}}},
        _deployment("pending-pvc", volume_pvc="pending-pvc-data")]),
    _s("readiness-fail", "readiness_probe_failed", [_deployment("readiness-fail", readiness=_http_probe("/nope"))]),
    _s("liveness-fail", "liveness_probe_failed", [_deployment("liveness-fail", liveness=_http_probe("/nope", failureThreshold=1))]),
    _s("bad-command", "bad_command", [_deployment("bad-command", image=BUSYBOX, command=["/app/start.sh"])]),
    _s("quota", "quota_exceeded", [
        {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "no-pods", "namespace": NS_QUOTA},
         "spec": {"hard": {"pods": "0"}}},
        _deployment("quota", ns=NS_QUOTA)], namespace=NS_QUOTA),
    # Applied last: all worker nodes get a NoSchedule taint just for this scenario.
    _s("pending-taint", "unschedulable_taint", [_deployment("pending-taint")], needs_taint=True),
    _s("healthy-web", "healthy", [_deployment("healthy-web", readiness=_http_probe("/"))], expect_ready=True),
]

NAMESPACES = [NS, NS_QUOTA]
