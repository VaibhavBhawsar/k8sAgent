"""Rule-based diagnosis over a (redacted) snapshot. Deterministic, so it can be scored."""
import re
from dataclasses import dataclass, field


@dataclass
class Fix:
    description: str
    argv: list[str]  # full kubectl argument list, without the leading "kubectl"
    namespace: str = ""


@dataclass
class Diagnosis:
    cause: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    fix: Fix | None = None
    advice: str = ""
    pod: str = ""


def _mem_to_mi(q: str) -> int:
    m = re.fullmatch(r"(\d+)(Ki|Mi|Gi|M|G)?", q)
    if not m:
        return 256
    n, unit = int(m.group(1)), m.group(2) or ""
    return {"Ki": max(n // 1024, 1), "Mi": n, "Gi": n * 1024, "M": n, "G": n * 1000, "": max(n // 2**20, 1)}[unit]


def _workload(pod: dict) -> str:
    """Name the owning Deployment: from owner ReplicaSet (strip the hash), else common labels."""
    for ref in pod["metadata"].get("ownerReferences", []) or []:
        if ref.get("kind") == "ReplicaSet" and "-" in ref["name"]:
            return f"deployment/{ref['name'].rsplit('-', 1)[0]}"
    labels = pod["metadata"].get("labels", {})
    app = labels.get("app") or labels.get("app.kubernetes.io/name")
    return f"deployment/{app}" if app else ""


def _pod_events(snap: dict, pod_name: str) -> list[dict]:
    return [e for e in snap.get("events", []) if e.get("involvedObject", {}).get("name") == pod_name]


def _tail(text: str, n: int = 3) -> list[str]:
    return [l for l in (text or "").strip().splitlines() if l][-n:]


def _diagnose_pod(snap: dict, pod: dict) -> Diagnosis | None:
    name = pod["metadata"]["name"]
    ns = pod["metadata"].get("namespace", snap.get("namespace", "default"))
    status = pod.get("status", {})
    events = _pod_events(snap, name)
    ev_text = " | ".join(f"{e['reason']}: {e['message']}" for e in events)
    wl = _workload(pod)

    def mk(cause, summary, evidence, fix=None, advice=""):
        return Diagnosis(cause, summary, evidence, fix, advice, name)

    # --- scheduling problems
    for cond in status.get("conditions", []):
        if cond.get("type") == "PodScheduled" and cond.get("status") == "False":
            msg = cond.get("message", "")
            ev = [msg]
            if "Insufficient cpu" in msg:
                return mk("unschedulable_cpu", "No node has enough free CPU for this pod's request.", ev,
                          advice="Lower resources.requests.cpu or add node capacity.")
            if "Insufficient memory" in msg:
                return mk("unschedulable_memory", "No node has enough free memory for this pod's request.", ev,
                          advice="Lower resources.requests.memory or add node capacity.")
            if "node(s) didn't match" in msg and ("selector" in msg or "affinity" in msg):
                return mk("unschedulable_node_selector", "The pod's nodeSelector/affinity matches no node.", ev,
                          advice="Fix the nodeSelector or label a node to match it.")
            if "untolerated taint" in msg:
                return mk("unschedulable_taint", "All nodes have taints the pod does not tolerate.", ev,
                          advice="Add a matching toleration or use untainted nodes.")
            if "unbound immediate PersistentVolumeClaims" in msg or "persistentvolumeclaim" in msg.lower():
                return mk("pvc_unbound", "The pod waits on a PersistentVolumeClaim that is not bound.", ev,
                          advice="Check the PVC's storageClassName and that a matching PV or provisioner exists.")
            return mk("unschedulable_other", "The pod cannot be scheduled.", ev)

    for st in status.get("containerStatuses", []):
        cname = st["name"]
        waiting = st.get("state", {}).get("waiting") or {}
        wreason, wmsg = waiting.get("reason", ""), waiting.get("message", "")
        last = st.get("lastState", {}).get("terminated") or {}
        cur = st.get("state", {}).get("terminated") or {}
        term = last or cur
        logs = snap.get("logs", {}).get(f"{name}/{cname}", "")
        image = st.get("image", "")

        # --- image problems
        if wreason == "InvalidImageName":
            return mk("invalid_image_name", f"Image reference '{image}' is not valid.", [wmsg],
                      advice="Correct the image name in the Deployment.")
        if wreason in ("ImagePullBackOff", "ErrImagePull"):
            text = f"{wmsg} {ev_text}"
            ev = [t for t in [wmsg] if t] + [f"{e['reason']}: {e['message']}" for e in events if "pull" in e["message"].lower()][:2]
            if re.search(r"(?i)manifest unknown|manifest.*not found|not found: manifest|failed to resolve reference.*: not found", text):
                return mk("image_tag_not_found", f"The registry has no such tag for image '{image}'.", ev,
                          advice=f"Set an existing tag, e.g. kubectl set image {wl or 'deployment/<name>'} {cname}=<image>:<valid-tag>")
            if re.search(r"(?i)unauthorized|authentication required|pull access denied|denied|forbidden|failed to authorize", text):
                return mk("image_pull_denied", f"The registry denied access to '{image}'. Either the repository name is wrong or credentials are missing.", ev,
                          advice="Check the repository name, then create an imagePullSecret and reference it in the pod spec.")
            return mk("image_pull_other", f"Cannot pull image '{image}'.", ev)

        # --- config references
        if wreason == "CreateContainerConfigError":
            m = re.search(r'(configmap|secret) "([^"]+)" not found', wmsg)
            if m:
                kind, ref = m.groups()
                return mk(f"missing_{kind}", f"The pod references {kind} '{ref}' which does not exist in namespace {ns}.", [wmsg],
                          advice=f"Create the {kind} '{ref}' or fix the reference.")
            m = re.search(r"couldn't find key (\S+) in (ConfigMap|Secret) \S+/(\S+)", wmsg)
            if m:
                key, kind, ref = m.groups()
                return mk(f"missing_{kind.lower()}_key", f"{kind} '{ref}' has no key '{key}'.", [wmsg],
                          advice=f"Add key '{key}' to the {kind} or fix the reference.")
            return mk("config_error", "Container config error.", [wmsg])

        # --- runtime failures
        if term.get("reason") == "OOMKilled":
            cur_limit = ((pod["spec"]["containers"][0].get("resources") or {}).get("limits") or {}).get("memory", "128Mi")
            new = max(_mem_to_mi(cur_limit) * 2, 256)
            ev = [f"Container '{cname}' last state: OOMKilled (exit code {term.get('exitCode')}), restarts: {st.get('restartCount')}",
                  f"Current memory limit: {cur_limit}"] + _tail(logs, 2)
            fix = Fix(f"Raise memory limit of {cname} from {cur_limit} to {new}Mi",
                      ["set", "resources", wl, "-n", ns, "-c", cname, f"--limits=memory={new}Mi"], ns) if wl else None
            return mk("oom_killed", f"Container '{cname}' exceeds its memory limit ({cur_limit}) and is killed.", ev, fix,
                      "If memory keeps growing after the increase, look for a leak instead of raising the limit again.")
        start_text = f"{term.get('message','')} {wmsg} {ev_text}"
        if (term.get("exitCode") in (126, 127) or term.get("reason") == "StartError" or wreason == "RunContainerError"
                or re.search(r"executable file not found|exec format error|unable to start container process|OCI runtime create failed", start_text)):
            return mk("bad_command", f"Container '{cname}' cannot start its command (exit {term.get('exitCode')}).",
                      [term.get("message", "") or wmsg or start_text.strip()] + _tail(logs, 2),
                      advice="Fix the command/args in the Deployment or the image entrypoint.")
        if re.search(r"Liveness probe failed", ev_text) and (wreason == "CrashLoopBackOff" or st.get("restartCount", 0) > 0):
            ev = [f"{e['reason']}: {e['message']}" for e in events if "Liveness" in e["message"] or e["reason"] == "Killing"][:3]
            return mk("liveness_probe_failed", f"Kubernetes keeps killing '{cname}' because its liveness probe fails.", ev,
                      advice="Check the probe path/port and initialDelaySeconds against how long the app takes to start.")
        if wreason == "CrashLoopBackOff" or (term and term.get("exitCode", 0) != 0):
            ev = [f"Container '{cname}' exit code {term.get('exitCode')} ({term.get('reason', 'Error')}), restarts: {st.get('restartCount')}"] + _tail(logs, 3)
            return mk("app_crash", f"The application in '{cname}' crashes on startup. See the last log lines for the error.", ev,
                      advice="This needs an application or configuration fix. Read the log lines above.")

        # --- running but not ready
        if st.get("state", {}).get("running") and not st.get("ready"):
            if "Readiness probe failed" in ev_text:
                ev = [f"{e['reason']}: {e['message']}" for e in events if "Readiness" in e["message"]][:2]
                return mk("readiness_probe_failed", f"'{cname}' runs but never becomes Ready, so it gets no traffic.", ev,
                          advice="Check the readiness probe path/port, and that the app listens on the same port.")

    # --- unhealthy but no rule matched: hand over to the AI fallback with whatever we have
    sts = status.get("containerStatuses", [])
    if status.get("phase") in ("Pending", "Failed", "Unknown") or any(not s.get("ready") for s in sts):
        if status.get("phase") != "Succeeded" and not _just_starting(status):
            evidence = [f"phase: {status.get('phase')}"] + [e["reason"] + ": " + e["message"] for e in events[:3]]
            return mk("unknown", "The pod is not healthy and no built-in rule explains why.", evidence,
                      advice="See the AI analysis below if enabled, otherwise run `kubectl describe pod`.")
    return None


def _just_starting(status: dict) -> bool:
    """ContainerCreating / Pending-without-conditions is normal for the first seconds."""
    for st in status.get("containerStatuses", []):
        if (st.get("state", {}).get("waiting") or {}).get("reason") in ("ContainerCreating", "PodInitializing"):
            return True
    return status.get("phase") == "Pending" and not status.get("conditions")


def diagnose(snap: dict) -> list[Diagnosis]:
    results = []
    for pod in snap.get("pods", []):
        d = _diagnose_pod(snap, pod)
        if d:
            results.append(d)
    if not results:
        for e in snap.get("events", []):
            if e.get("reason") == "FailedCreate" and "exceeded quota" in e.get("message", ""):
                results.append(Diagnosis("quota_exceeded", "The namespace ResourceQuota blocks new pods.", [e["message"]],
                                         advice="Free up quota, raise the ResourceQuota, or lower the pod's requests."))
                break
    if not results:
        results.append(Diagnosis("healthy", "No problems found in the pods and events I can see.", []))
    return results
