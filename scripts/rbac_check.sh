#!/usr/bin/env bash
# Verify the RBAC manifests grant exactly what is intended. Needs a cluster and admin kubectl.
set -u
R="system:serviceaccount:k8s-agent:k8s-agent-reader"
F="system:serviceaccount:k8s-agent:k8s-agent-fixer"
fail=0

expect() {  # expect yes|no <description> <kubectl auth can-i args...>
  local want=$1 desc=$2; shift 2
  local got; got=$(kubectl auth can-i "$@" 2>/dev/null)
  if [ "$got" = "$want" ]; then echo "ok   $desc"; else echo "FAIL $desc (wanted $want, got $got)"; fail=1; fi
}

kubectl apply -f deploy/rbac/reader.yaml -f deploy/rbac/fixer.yaml >/dev/null
kubectl create namespace rbac-opt-in --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create namespace rbac-opt-out --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sed 's/namespace: shop /namespace: rbac-opt-in /' deploy/rbac/fixer-binding.example.yaml | kubectl apply -f - >/dev/null

echo "-- reader"
expect yes "reader can get pods (all namespaces)" get pods -A --as=$R
expect yes "reader can read pod logs"             get pods/log -n rbac-opt-in --as=$R
expect yes "reader can list events"               list events -A --as=$R
expect no  "reader cannot read secrets"           get secrets -A --as=$R
expect no  "reader cannot read configmaps"        get configmaps -A --as=$R
expect no  "reader cannot delete pods"            delete pods -n rbac-opt-in --as=$R
expect no  "reader cannot patch deployments"      patch deployments -n rbac-opt-in --as=$R
expect no  "reader cannot exec into pods"         create pods/exec -n rbac-opt-in --as=$R

echo "-- fixer"
expect yes "fixer can patch deployments in opted-in namespace"  patch deployments -n rbac-opt-in --as=$F
expect no  "fixer cannot patch deployments elsewhere"           patch deployments -n rbac-opt-out --as=$F
expect no  "fixer cannot patch in kube-system"                  patch deployments -n kube-system --as=$F
expect no  "fixer cannot delete deployments"                    delete deployments -n rbac-opt-in --as=$F
expect no  "fixer cannot read secrets"                          get secrets -n rbac-opt-in --as=$F
expect no  "fixer cannot create deployments"                    create deployments -n rbac-opt-in --as=$F

kubectl delete namespace rbac-opt-in rbac-opt-out --wait=false >/dev/null 2>&1
[ $fail -eq 0 ] && echo "RBAC OK" || echo "RBAC CHECK FAILED"
exit $fail
