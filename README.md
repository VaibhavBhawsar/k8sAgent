# Kubernetes troubleshooting agent

Reads pod status, events and logs, explains the likely cause, and proposes a fix that runs only after you approve it.

## Safety model
- Collection is read-only: only `kubectl get` / `logs` on pods, events, deployments, replicasets and PVCs. Secrets are never read (`collector.py`).
- Env values, secret-looking log text and event messages are redacted before diagnosis or any LLM call (`redact.py`).
- The LLM (optional) gets text only and has no tools (`llm.py`).
- Fixes are limited to `set resources`, `set image`, `rollout restart`, and run only after you type `y` (`fixer.py`).

## Run
```
python3 -m k8s_agent.eval                                               # score the 20 scenarios + 1 healthy control
python3 -m k8s_agent.cli ask "Why is payment crashing?" --scenario oom-payment
python3 -m k8s_agent.cli ask "Why is payment crashing?" -n shop --app payment   # live cluster (needs kubectl)
```
Optional AI explanation: `export ANTHROPIC_API_KEY=... K8S_AGENT_MODEL=<model id>`.

## Local cluster for real testing
```
kind create cluster
kubectl create ns shop
kubectl -n shop create deployment payment --image=nginx
kubectl -n shop set resources deployment/payment --limits=memory=4Mi   # force OOM
```
