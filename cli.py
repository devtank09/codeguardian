"""CodeGuardian AI command line.

  python cli.py scan <path-or-git-url> [--ref BRANCH]   full repository scan
  python cli.py evaluate                                 scan test_repo and score vs ground truth
  python cli.py feedback <repo> <fingerprint> <decision> <user> [reason]
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def cmd_scan(args) -> int:
    from orchestrator.graph import run_scan

    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    result = run_scan(scan_id, args.repo, ref=args.ref)
    es = (result.get("report_draft") or {}).get("executive_summary", {})
    print(json.dumps({"scan_id": scan_id, "report_status": result.get("report_status"),
                      "errors": result.get("errors"), "overall_risk": es.get("overall_risk"),
                      "counts": es.get("counts_by_severity"), "reports": result.get("report_paths")}, indent=2))
    return 0 if result.get("report_status") == "approved" else 1


def cmd_evaluate(args) -> int:
    from eval.evaluate import evaluate
    from orchestrator.graph import run_scan

    scan_id = f"eval-{uuid.uuid4().hex[:8]}"
    result = run_scan(scan_id, str(ROOT / "test_repo"))
    gt = json.loads((ROOT / "test_repo" / "ground_truth.json").read_text(encoding="utf-8"))
    metrics = evaluate(result["report_draft"]["findings"], gt)
    out = ROOT / ".data" / "evaluation.json"
    out.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    return 0 if metrics["meets_success_criteria"] else 1


def cmd_feedback(args) -> int:
    from memory.store import get_store

    print(json.dumps(get_store().add_feedback(args.repo, args.fingerprint, args.decision, args.user, args.reason)))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="codeguardian")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("repo")
    s.add_argument("--ref", default="HEAD")
    s.set_defaults(fn=cmd_scan)
    e = sub.add_parser("evaluate")
    e.set_defaults(fn=cmd_evaluate)
    f = sub.add_parser("feedback")
    for a in ("repo", "fingerprint", "decision", "user"):
        f.add_argument(a)
    f.add_argument("reason", nargs="?", default="")
    f.set_defaults(fn=cmd_feedback)
    args = p.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
