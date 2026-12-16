#!/usr/bin/env bash
# End-to-end on a real cluster: break an app, let the agent diagnose it as the read-only
# ServiceAccount, approve the fix, and confirm the fix ran as the fixer ServiceAccount and worked.
# Needs: a throwaway cluster, admin kubectl, deploy/rbac applied (scripts/rbac_check.sh does that).
set -eu
NS=e2e
export K8S_AGENT_AUDIT_LOG="$(mktemp -d)/audit.log"
export K8S_AGENT_READER_SA=k8s-agent:k8s-agent-reader
export K8S_AGENT_FIXER_SA=k8s-agent:k8s-agent-fixer

kubectl create namespace $NS --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sed "s/namespace: shop /namespace: $NS /" deploy/rbac/fixer-binding.example.yaml | kubectl apply -f - >/dev/null

# 80 MB of memory with a 64Mi limit: OOMKilled. The agent raises it to 256Mi (double, minimum 256Mi), which fits.
cat > /tmp/oomtest.json <<'MANIFEST'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"oomtest","namespace":"e2e"},
 "spec":{"replicas":1,"selector":{"matchLabels":{"app":"oomtest"}},
  "template":{"metadata":{"labels":{"app":"oomtest"}},
   "spec":{"containers":[{"name":"oomtest","image":"python:3.12-alpine",
     "command":["python","-c","import time; a=b'a'*(80*1024*1024); time.sleep(600)"],
     "resources":{"requests":{"memory":"32Mi"},"limits":{"memory":"64Mi"}}}]}}}}
MANIFEST
kubectl apply -f /tmp/oomtest.json >/dev/null

echo "waiting for OOMKilled ..."
reason=""
for i in $(seq 1 60); do
  reason=$(kubectl -n $NS get pods -l app=oomtest -o jsonpath='{.items[*].status.containerStatuses[*].lastState.terminated.reason}' 2>/dev/null || true)
  case "$reason" in *OOMKilled*) break;; esac
  sleep 3
done
case "$reason" in
  *OOMKilled*) ;;
  *) echo "FAIL: pod never OOMKilled (last reason: '$reason')"; kubectl -n $NS describe pods | tail -30; exit 1;;
esac

echo "=== scan finds the broken pod on its own (no question, no terminal: any fix prompt is declined) ==="
python -m k8s_agent.cli scan -n $NS --no-ai < /dev/null | tee /tmp/e2e-scan.out || true
grep -q "oom_killed" /tmp/e2e-scan.out || { echo "FAIL: scan did not find the OOM pod"; exit 1; }
grep -q "skipped: not approved" /tmp/e2e-scan.out || { echo "FAIL: fix was not declined without a terminal"; exit 1; }

echo "=== agent run (reader SA for reads, fixer SA for the fix) ==="
echo y | python -m k8s_agent.cli "why is oomtest crashing?" -n $NS --no-ai | tee /tmp/e2e.out
grep -q "oom_killed" /tmp/e2e.out || { echo "FAIL: agent did not report oom_killed"; exit 1; }
grep -q "successfully rolled out" /tmp/e2e.out || { echo "FAIL: rollout did not complete"; exit 1; }

limit=$(kubectl -n $NS get deployment oomtest -o jsonpath='{.spec.template.spec.containers[0].resources.limits.memory}')
[ "$limit" = "256Mi" ] || { echo "FAIL: expected limit 256Mi, got '$limit'"; exit 1; }

echo "waiting for the pod to stay up ..."
sleep 20
ready=$(kubectl -n $NS get pods -l app=oomtest -o jsonpath='{.items[*].status.containerStatuses[0].ready}')
restarts=$(kubectl -n $NS get pods -l app=oomtest -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}')
echo "ready=$ready restarts=$restarts"
[ "$(echo "$ready" | tr ' ' '\n' | sort -u | xargs)" = "true" ] || { echo "FAIL: pod not Ready after fix"; exit 1; }

echo "=== scan again: the old pod is gone and the new one is healthy ==="
python -m k8s_agent.cli scan -n $NS --no-ai < /dev/null | tee /tmp/e2e-scan2.out
grep -q "No problems found" /tmp/e2e-scan2.out || { echo "FAIL: scan still reports problems after the fix"; exit 1; }

python -m k8s_agent.cli audit verify
python -m k8s_agent.cli audit show -n 10
grep -q '"event": "fix_executed"' "$K8S_AGENT_AUDIT_LOG" && grep -q '"healthy_after": true' "$K8S_AGENT_AUDIT_LOG" \
  || { echo "FAIL: audit log missing a successful fix_executed entry"; exit 1; }
grep -q 'k8s-agent-fixer' "$K8S_AGENT_AUDIT_LOG" || { echo "FAIL: audit log does not record the fixer identity"; exit 1; }

kubectl delete namespace $NS --wait=false >/dev/null 2>&1 || true
echo "E2E OK"
