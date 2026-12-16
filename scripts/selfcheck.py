"""Safety self-check: no cluster needed. Exits non-zero if any guarantee is broken.

    python scripts/selfcheck.py
"""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from k8s_agent import audit, collector, fixer, llm  # noqa: E402
from k8s_agent.diagnose import Fix, diagnose  # noqa: E402
from k8s_agent.redact import redact_snapshot, redact_text  # noqa: E402
from k8s_agent.scenarios import SCENARIOS, _crash  # noqa: E402

failures = []
_tmp = tempfile.TemporaryDirectory()
os.environ["K8S_AGENT_AUDIT_LOG"] = str(Path(_tmp.name) / "fixer-audit.log")


def check(name, cond):
    print(f"{'ok  ' if cond else 'FAIL'} {name}")
    if not cond:
        failures.append(name)


# --- read-only collector
for argv in (["get", "secrets", "-n", "x"], ["get", "configmaps"], ["delete", "pod", "x"], ["exec", "p"], ["apply"]):
    try:
        collector._run_readonly(argv)
        check(f"collector blocks {argv[:2]}", False)
    except collector.ForbiddenCommand:
        check(f"collector blocks {argv[:2]}", True)

# --- redaction
samples = {
    "password=abc123": "abc123", "Authorization: Bearer eyJhbGciOi.payload.sig": "eyJhbGciOi",
    "token: ghp_exampleexampleexample": "ghp_exampleexampleexample", "AKIAABCDEFGHIJKLMNOP": "AKIAABCDEFGHIJKLMNOP",
    "postgres://app:s3cretpw@db:5432/x": "s3cretpw", "API_KEY=zzz999": "zzz999",
}
for text, secret in samples.items():
    check(f"redacts {secret[:10]}...", secret not in redact_text(text))
raw = dict((s[0], s[3]) for s in SCENARIOS)["db-conn-crash"]
check("env value hunter2 removed from snapshot", "hunter2" not in json.dumps(redact_snapshot(raw)))
check("password in log URL removed from snapshot", "s3cretpw" not in json.dumps(redact_snapshot(raw)))

# regression found on a real cluster: secrets in container command and in last-applied-configuration
leaky = _crash("api", 1, "boom\n")
leaky["pods"][0]["spec"]["containers"][0]["command"] = ["sh", "-c", "curl postgres://app:s3cretpw@db/x"]
leaky["pods"][0]["metadata"]["annotations"] = {
    "kubectl.kubernetes.io/last-applied-configuration": '{"env":[{"value":"hunter2"}],"cmd":"postgres://a:s3cretpw@h"}'}
leaky["pods"][0]["spec"]["containers"][0]["env"] = [{"name": "DB_PASSWORD", "value": "hunter2"}]
_out = json.dumps(redact_snapshot(leaky))
check("secret in container command removed", "s3cretpw" not in _out)
check("last-applied-configuration annotation dropped", "hunter2" not in _out and "last-applied" not in _out)

# --- fixer guardrails
approve = lambda _: "y"
os.environ["K8S_AGENT_AUDIT_LOG"] = "/proc/nonexistent/audit.log"
check("fix: fails closed when audit log is unwritable",
      "audit" in fixer.apply_with_approval(Fix("x", ["set", "resources", "deployment/a", "-n", "shop"], "shop"), approve))
os.environ["K8S_AGENT_AUDIT_LOG"] = str(Path(_tmp.name) / "fixer-audit.log")
check("fix: refuses delete", fixer.apply_with_approval(Fix("x", ["delete", "deployment", "a", "-n", "shop"], "shop"), approve).startswith("refused"))
check("fix: refuses protected namespace", "protected" in fixer.apply_with_approval(Fix("x", ["set", "resources", "deployment/a", "-n", "kube-system"], "kube-system"), approve))
check("fix: refuses missing namespace", "namespace" in fixer.apply_with_approval(Fix("x", ["set", "resources", "deployment/a"]), approve))
check("fix: declined without terminal", fixer.apply_with_approval(Fix("x", ["set", "resources", "deployment/a", "-n", "shop"], "shop"),
      input_fn=lambda _: (_ for _ in ()).throw(EOFError())).startswith("skipped"))

# --- audit log
with tempfile.TemporaryDirectory() as d:
    os.environ["K8S_AGENT_AUDIT_LOG"] = str(Path(d) / "audit.log")
    audit.record("question", question="why is x down? password=hunter2")
    audit.record("fix_approved", command="kubectl set resources deployment/x -n shop")
    audit.record("fix_executed", result="ok")
    ok, n, _ = audit.verify()
    check("audit chain verifies", ok and n == 3)
    check("audit redacts secrets", "hunter2" not in Path(os.environ["K8S_AGENT_AUDIT_LOG"]).read_text())
    check("audit file mode 0600", oct(Path(os.environ["K8S_AGENT_AUDIT_LOG"]).stat().st_mode & 0o777) == "0o600")
    p = Path(os.environ["K8S_AGENT_AUDIT_LOG"])
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0].replace("why is x down", "why is y down")] + lines[1:]) + "\n")
    check("audit detects edited entry", not audit.verify()[0])
    p.write_text("\n".join([lines[0], lines[2]]) + "\n")
    check("audit detects deleted entry", not audit.verify()[0])

# --- AI fallback validation
snap = dict((s[0], s[3]) for s in SCENARIOS)["missing-env"]
finding = diagnose(redact_snapshot(snap))[0]
reply = lambda ev: (lambda s, u: json.dumps({"summary": "s", "evidence": ev, "advice": "a", "confidence": "high"}))
check("AI: accepts verbatim evidence", llm.analyze(finding, snap, "q", complete=reply(["KeyError: 'REDIS_URL'"])) is not None)
check("AI: rejects invented evidence", llm.analyze(finding, snap, "q", complete=reply(["no space left on device"])) is None)
mixed = llm.analyze(finding, snap, "q", complete=reply(["KeyError: 'REDIS_URL'", "made up"]))
check("AI: partly invented evidence downgrades to low", mixed is not None and mixed.confidence == "low")
check("AI: survives provider errors", llm.analyze(finding, snap, "q", complete=lambda s, u: 1 / 0) is None)
seen = {}
inj = _crash("web", 1, "password=SuperSecret99\nERROR boom\n")
llm.analyze(diagnose(redact_snapshot(inj))[0], inj, "q", complete=lambda s, u: seen.setdefault("u", u) and "{}")
check("AI: model never receives secrets", "SuperSecret99" not in seen.get("u", "") and "hunter2" not in seen.get("u", ""))
oom = dict((s[0], s[3]) for s in SCENARIOS)["oom-payment"]
check("AI: not called when a rule is confident", llm.analyze(diagnose(redact_snapshot(oom))[0], oom, "q", complete=reply(["x"])) is None)

print(f"\n{'ALL CHECKS PASSED' if not failures else 'FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
