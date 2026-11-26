"""Small oracle comparator, independent from detector logic and finding counts."""
from collections import Counter
from urllib.parse import urlsplit


def compare_fixtures(oracle, findings, *, scan_completed: bool, executed_modules):
    ids = [case["case_id"] for case in oracle]
    if len(set(ids)) != len(ids):
        raise ValueError("Oracle case IDs must be unique.")
    rows = []
    for case in oracle:
        if type(case["expected_vulnerable"]) is not bool:
            raise ValueError("Oracle expectations must be explicit booleans.")
        detected = any(f["type"] == case["finding_type"] and f["scanner_module"] == case["module"]
                       and urlsplit(f["url"]).path == case["path"] for f in findings)
        expected = case["expected_vulnerable"]
        evaluated = scan_completed and case["module"] in executed_modules
        label = ("TP" if detected else "FN") if expected else ("FP" if detected else "TN")
        rows.append({"case_id": case["case_id"], "expected_vulnerable": expected,
                     "observed_detected": detected if evaluated else None,
                     "classification": label if evaluated else "INCOMPLETE"})
    counts = Counter(row["classification"] for row in rows)
    vulnerable = sum(case["expected_vulnerable"] for case in oracle)
    safe = len(oracle) - vulnerable
    return {
        "cases": rows,
        "counts": {key: counts[key] for key in ("TP", "FP", "TN", "FN", "INCOMPLETE")},
        "known_vulnerable_cases": vulnerable, "known_safe_cases": safe,
        "detection_coverage": counts["TP"] / vulnerable if not counts["INCOMPLETE"] and vulnerable else None,
        "false_positive_rate": counts["FP"] / safe if not counts["INCOMPLETE"] and safe else None,
        "scope": "Only these versioned local fixtures; not a general accuracy or acceptance claim.",
    }
