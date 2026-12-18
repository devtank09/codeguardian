"""Evaluation (§8): precision, recall and F1 of reported findings vs. the seeded ground truth."""
from __future__ import annotations

import json
from pathlib import Path

SLACK = 2


def _match(f: dict, d: dict) -> bool:
    return (f["file_path"] == d["file"] and f["category"] == d["category"]
            and f["start_line"] <= d["end_line"] + SLACK and d["start_line"] <= f["end_line"] + SLACK)


def evaluate(findings: list[dict], ground_truth: dict) -> dict:
    defects = ground_truth["defects"]
    matched_defects, true_pos = set(), 0
    false_pos = []
    for f in findings:
        hits = [i for i, d in enumerate(defects) if _match(f, d)]
        if hits:
            true_pos += 1
            matched_defects.update(hits)
        else:
            false_pos.append(f"{f['file_path']}:{f['start_line']} {f['title']}")
    missed = [f"{d['file']}:{d['start_line']} {d['title']}" for i, d in enumerate(defects) if i not in matched_defects]
    recall = len(matched_defects) / len(defects) if defects else 1.0
    precision = true_pos / len(findings) if findings else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    vulns = [i for i, d in enumerate(defects) if d["category"] == "vulnerability"]
    vuln_recall = len([i for i in vulns if i in matched_defects]) / len(vulns) if vulns else 1.0
    return {"seeded": len(defects), "reported": len(findings), "true_positives": true_pos,
            "recall": round(recall, 3), "vulnerability_recall": round(vuln_recall, 3),
            "precision": round(precision, 3), "f1": round(f1, 3),
            "false_positive_rate": round(1 - precision, 3), "missed": missed, "false_positives": false_pos,
            "meets_success_criteria": recall >= 0.8 and (1 - precision) <= 0.2}


def evaluate_report(report_json: Path, ground_truth: Path) -> dict:
    report = json.loads(report_json.read_text(encoding="utf-8"))
    return evaluate(report["findings"], json.loads(ground_truth.read_text(encoding="utf-8")))
