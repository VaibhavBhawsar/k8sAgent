"""Score the diagnoser on the scenarios: python -m k8s_agent.eval"""
from .diagnose import diagnose
from .redact import redact_snapshot
from .scenarios import HEALTHY, SCENARIOS


def run() -> int:
    correct = 0
    rows = []
    for sid, _q, expected, snap in SCENARIOS + [HEALTHY]:
        got = diagnose(redact_snapshot(snap))[0].cause  # the agent only sees redacted data
        ok = got == expected
        correct += ok
        rows.append((sid, expected, got, ok))
    for sid, expected, got, ok in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {sid:<20} expected={expected:<28} got={got}")
    print(f"\n{correct}/{len(rows)} correct ({correct / len(rows):.0%}); includes 1 healthy control")
    return 0 if correct == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(run())
