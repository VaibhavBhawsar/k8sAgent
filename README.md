# k8s-agent: Kubernetes troubleshooting agent

When an app fails on Kubernetes, this tool reads pod status, events and logs, explains the likely cause with evidence, and proposes a fix that runs only after you approve it.

Example (illustrative output, based on the built-in `oom-payment` scenario):

```
$ k8s-agent "why is my payment app crashing?" -n shop
looking at: payment (shop)
1 problem(s) found in 1 pod(s).

[oom_killed] payment-7d9f8c6b5-x2k4q
Container 'payment' exceeds its memory limit (128Mi) and is killed.
  evidence: Container 'payment' last state: OOMKilled (exit code 137), restarts: 6
  evidence: Current memory limit: 128Mi

Proposed fix: Raise memory limit of payment from 128Mi to 256Mi
  context: kind-dev
  $ kubectl set resources deployment/payment -n shop -c payment --limits=memory=256Mi
Run this command? [y/N]
```

## Install and use

Python 3.10+ and `kubectl` on your PATH. No other dependencies.

```
pip install .
k8s-agent scan                        # every unhealthy pod in your current namespace
k8s-agent scan -A                     # all namespaces
k8s-agent "why is payment crashing?"  # the app is matched from your words, no --app needed
k8s-agent ask "why is x down?" -n shop --json
k8s-agent audit show                  # what the agent did
k8s-agent audit verify                # detect edits to the audit log
k8s-agent ask "..." --scenario oom-payment   # offline demo, no cluster needed
```

## What it detects

OOM kills, image tag not found, image pull denied (wrong repository or missing credentials), invalid image name, missing ConfigMap or Secret (and missing keys), unschedulable pods (CPU, memory, node selector, taint), unbound PVC, failing readiness or liveness probes, commands that cannot start, namespace quota exceeded, and generic application crashes (with the last log lines). Anything else unhealthy is reported as `unknown` and handed to the optional AI fallback.

Only the OOM case proposes an automatic fix today. Other causes give specific advice.

## Safety model

| Risk | Control | Where |
|---|---|---|
| Agent reads secrets | Only `get`/`logs` on pods, events, deployments, replicasets, PVCs. Secrets and ConfigMaps are not on the list. | `collector.py` |
| Secrets in logs, env, commands, annotations | Every string is redacted; env values and `last-applied-configuration` are dropped. | `redact.py` |
| Secrets sent to an AI model | The model gets one redacted pod, no tools. | `llm.py` |
| Model invents causes | Every quoted evidence line must appear word for word in the data. Otherwise the answer is rejected. Output is advice text, never a command. | `llm.py` |
| Runaway changes | Only `set resources`, `set image`, `rollout restart`. Needs an explicit, non-protected namespace, your `y`, and a passing server-side dry run. No terminal means no approval. | `fixer.py` |
| No record of actions | Hash-chained audit log. A fix will not run if the log cannot be written. | `audit.py` |
| Too much cluster access | Reads and fixes can run as separate least-privilege ServiceAccounts. | `deploy/rbac/` |

Protected namespaces default to `kube-system,kube-public,kube-node-lease`. Override with `K8S_AGENT_PROTECTED_NAMESPACES`.

### Least-privilege setup

```
kubectl apply -f deploy/rbac/reader.yaml -f deploy/rbac/fixer.yaml
# opt a namespace in to approved fixes (edit the namespace in the file first):
kubectl apply -f deploy/rbac/fixer-binding.example.yaml

export K8S_AGENT_READER_SA=k8s-agent:k8s-agent-reader   # reads run as this identity
export K8S_AGENT_FIXER_SA=k8s-agent:k8s-agent-fixer     # approved fixes run as this identity
```

The reader cannot read Secrets or ConfigMaps, exec into pods, or change anything. The fixer can only patch Deployments, and only in namespaces you bound it to. `scripts/rbac_check.sh` verifies this with `kubectl auth can-i`. Impersonation needs a user who is allowed to impersonate ServiceAccounts (cluster admins are).

### Audit log

`~/.k8s-agent/audit.log` (override with `K8S_AGENT_AUDIT_LOG`), mode 0600. One JSON line per question, diagnosis, proposed fix, approval, execution and result, each containing the hash of the previous line. `k8s-agent audit verify` detects edited or deleted entries. This is tamper-evident, not tamper-proof: someone who can rewrite the whole file can rebuild the chain, so ship it to a remote system if that matters.

## AI fallback (optional)

```
export ANTHROPIC_API_KEY=...  K8S_AGENT_MODEL=<model id>
```

Used only when the rules return a generic result (`unknown`, `app_crash`, and similar). Disable per run with `--no-ai`. Not tested against a live model yet. The validation and secret handling are tested with a fake model (`scripts/selfcheck.py`).

## Evidence that it works

CI runs three checks on every pull request:

1. **Real cluster (kind):** 20 broken workloads plus 1 healthy control are deployed and diagnosed, with all reads running as the read-only ServiceAccount. Latest result: **21/21 correct, no secrets in the redacted output** (the harness plants known secret strings and searches for them). Run it yourself: `python -m k8s_agent.live_eval` on a throwaway cluster.
2. **End to end:** break an app, scan, approve the fix, confirm the new limit and a healthy pod, verify the audit chain and that the fixer identity was recorded (`scripts/e2e_fix.sh`).
3. **Offline:** replays the 21 real snapshots saved in `tests/fixtures/real` and the safety self-check (`python -m k8s_agent.eval --fixtures tests/fixtures/real`, `python scripts/selfcheck.py`).

The first real-cluster run found a secret leak that synthetic tests missed (a password inside a container command and in the `last-applied-configuration` annotation). It is fixed, and a regression check covers it.

### What this does not prove

- The 21 scenarios were written by the project author, one cluster version, one runtime (containerd). Error wording differs across versions and runtimes. Treat 100% as "the known cases pass", not as an expected hit rate on arbitrary failures.
- Each scenario has one clear cause. Real incidents often have several, or a cause outside the pod (a Service selector, a dependency that is down). Those are not covered.
- The AI fallback has not been run against a real model.
- Only reads of pods, events, logs, Deployments, ReplicaSets and PVCs are implemented. Nodes, Services, Ingress, HPA and network policies are not examined.

## Layout

```
k8s_agent/   collector, redact, diagnose, fixer, llm, audit, cli, scenarios, live_eval, eval
deploy/      kind config, RBAC manifests
scripts/     selfcheck.py, rbac_check.sh, e2e_fix.sh
tests/fixtures/real/   redacted snapshots captured from a real cluster by CI
```
