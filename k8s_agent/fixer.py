"""Run a proposed fix only after the user types an explicit approval."""
import subprocess

from .diagnose import Fix

# Only these mutating commands can ever be executed, and only via an approved Fix.
ALLOWED_FIXES = {("set", "resources"), ("set", "image"), ("rollout", "restart")}


def is_allowed(fix: Fix) -> bool:
    return tuple(fix.argv[:2]) in ALLOWED_FIXES


def apply_with_approval(fix: Fix, input_fn=input, dry_run: bool = False) -> str:
    if not is_allowed(fix):
        return "refused: command type is not on the fix allowlist"
    cmd = ["kubectl", *fix.argv]
    print(f"\nProposed fix: {fix.description}\n  $ {' '.join(cmd)}")
    if input_fn("Run this command? [y/N] ").strip().lower() not in ("y", "yes"):
        return "skipped: not approved"
    if dry_run:
        return "approved (dry run, not executed)"
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return (out.stdout or out.stderr).strip()
