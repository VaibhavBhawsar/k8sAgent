"""Run a proposed fix only after the user types an explicit approval.

Safety checks, in order:
  1. the command type must be on ALLOWED_FIXES
  2. the target namespace must be explicit (-n) and not protected
  3. the user must type y after seeing the exact command
  4. a server-side dry run must succeed first
  5. after applying, wait for the rollout and report whether it became healthy
Every step is written to the audit log.
"""
import os
import subprocess

from . import audit
from .collector import current_context, impersonation_args
from .diagnose import Fix

# Only these mutating commands can ever be executed, and only via an approved Fix.
ALLOWED_FIXES = {("set", "resources"), ("set", "image"), ("rollout", "restart")}
DEFAULT_PROTECTED = "kube-system,kube-public,kube-node-lease"


def protected_namespaces() -> set[str]:
    return {n.strip() for n in os.environ.get("K8S_AGENT_PROTECTED_NAMESPACES", DEFAULT_PROTECTED).split(",") if n.strip()}


def fix_namespace(fix: Fix) -> str:
    if fix.namespace:
        return fix.namespace
    if "-n" in fix.argv and fix.argv.index("-n") + 1 < len(fix.argv):
        return fix.argv[fix.argv.index("-n") + 1]
    return ""


def check_fix(fix: Fix) -> str | None:
    """Return a refusal reason, or None if the fix may be offered for approval."""
    if tuple(fix.argv[:2]) not in ALLOWED_FIXES:
        return "command type is not on the fix allowlist"
    ns = fix_namespace(fix)
    if not ns:
        return "fix has no explicit namespace"
    if ns in protected_namespaces():
        return f"namespace '{ns}' is protected"
    return None


def _kubectl(argv, fixer_sa):
    return subprocess.run(["kubectl", *impersonation_args(fixer_sa), *argv], capture_output=True, text=True, timeout=120)


def apply_with_approval(fix: Fix, input_fn=input, dry_run: bool = False, fixer_sa: str | None = None) -> str:
    fixer_sa = fixer_sa or os.environ.get("K8S_AGENT_FIXER_SA")
    ctx = current_context()
    base = {"context": ctx, "command": "kubectl " + " ".join(fix.argv), "fixer_sa": fixer_sa}

    reason = check_fix(fix)
    try:
        audit.record("fix_refused" if reason else "fix_proposed", **({"reason": reason} if reason else {"description": fix.description}), **base)
    except OSError as e:  # fail closed: no audit trail, no changes to the cluster
        return f"refused: cannot write the audit log ({e}). Fixes require an audit trail"
    if reason:
        return f"refused: {reason}"

    print(f"\nProposed fix: {fix.description}\n  context: {ctx}\n  $ kubectl {' '.join(fix.argv)}")
    try:
        answer = input_fn("Run this command? [y/N] ")
    except EOFError:  # no terminal: never approve implicitly
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        audit.try_record("fix_declined", **base)
        return "skipped: not approved"
    try:
        audit.record("fix_approved", dry_run_only=dry_run, **base)  # must be on record before anything runs
    except OSError as e:
        return f"refused: cannot write the audit log ({e}). Fixes require an audit trail"
    if dry_run:
        return "approved (dry run, not executed)"

    check = _kubectl([*fix.argv, "--dry-run=server", "-o", "name"], fixer_sa)
    if check.returncode != 0:
        audit.try_record("fix_failed", stage="server_dry_run", error=check.stderr.strip(), **base)
        return f"aborted: server dry run failed: {check.stderr.strip()}"

    out = _kubectl(fix.argv, fixer_sa)
    result = (out.stdout or out.stderr).strip()
    if out.returncode != 0:
        audit.try_record("fix_failed", stage="apply", error=result, **base)
        return f"failed: {result}"

    workload = next((a for a in fix.argv if a.startswith("deployment/")), None)
    status = ""
    if workload:
        roll = _kubectl(["rollout", "status", workload, "-n", fix_namespace(fix), "--timeout=90s"], fixer_sa)
        status = (roll.stdout or roll.stderr).strip().splitlines()[-1] if (roll.stdout or roll.stderr).strip() else ""
        healthy = roll.returncode == 0
    else:
        healthy = None
    audit.try_record("fix_executed", result=result, rollout=status, healthy_after=healthy, **base)
    suffix = f"\n  rollout: {status or 'n/a'}" + ("" if healthy is not False else "\n  The rollout did not complete. Consider: kubectl rollout undo " + (workload or ""))
    return result + suffix
