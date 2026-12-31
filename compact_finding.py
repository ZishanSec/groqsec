#!/usr/bin/env python3
"""Compact groq_findings.jsonl into a minimal-token format for a downstream agent.

Drops empty-finding records, chunk-level summaries, and bookkeeping fields;
shortens keys; truncates evidence; dedupes near-identical findings that
overlapping chunks tend to produce; and lets you filter by severity/confidence
before the next agent ever sees a token.

Usage:
    python3 compact_finding.py groq_findings.jsonl --format jsonl > compact.jsonl
    python3 compact_finding.py groq_findings.jsonl --format md > compact.md
    python3 compact_finding.py groq_findings.jsonl --min-severity medium --min-confidence medium
"""

from __future__ import annotations

import argparse
import json
import sys

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
CONFIDENCE_ORDER = ["low", "medium", "high"]

# Short keys: file, line_start, line_end, severity, confidence, category, title, evidence, test_idea
SHORT_KEYS = {
    "file": "f",
    "line_start": "l0",
    "line_end": "l1",
    "severity": "sev",
    "confidence": "conf",
    "category": "cat",
    "title": "t",
    "evidence": "ev",
    "test_idea": "ti",
    "verified": "ok",
}


def rank(order, value, default=0):
    try:
        return order.index(value)
    except ValueError:
        return default


def load_records(path):
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def dedupe_key(file_, finding):
    # Overlapping chunks often re-report the same issue; collapse on
    # (file, category, title, first ~80 chars of evidence).
    ev = (finding.get("evidence") or "")[:80]
    return (file_, finding.get("category"), finding.get("title"), ev)


def compact(args):
    min_sev = rank(SEVERITY_ORDER, args.min_severity)
    min_conf = rank(CONFIDENCE_ORDER, args.min_confidence)

    seen = set()
    items = []

    for record in load_records(args.input):
        findings = record.get("findings") or []
        if not findings:
            continue
        file_ = record.get("file", "")

        for finding in findings:
            if rank(SEVERITY_ORDER, finding.get("severity")) < min_sev:
                continue
            if rank(CONFIDENCE_ORDER, finding.get("confidence")) < min_conf:
                continue

            key = dedupe_key(file_, finding)
            if key in seen:
                continue
            seen.add(key)

            evidence = (finding.get("evidence") or "").strip()
            if args.max_evidence_chars and len(evidence) > args.max_evidence_chars:
                evidence = evidence[: args.max_evidence_chars].rstrip() + "…"

            item = {
                "file": file_,
                "line_start": finding.get("line_start") or record.get("line_start", 0),
                "line_end": finding.get("line_end") or record.get("line_end", 0),
                "severity": finding.get("severity", ""),
                "confidence": finding.get("confidence", ""),
                "category": finding.get("category", ""),
                "title": finding.get("title", ""),
                "evidence": evidence,
                "test_idea": finding.get("test_idea", ""),
            }
            if "verified" in finding:
                item["verified"] = finding["verified"]
            if args.keep_why:
                item["why"] = finding.get("why", "")
            items.append(item)

    # Highest severity, then highest confidence, then file path — lets the
    # downstream agent (or a human) triage top-down without re-sorting.
    items.sort(
        key=lambda i: (
            -rank(SEVERITY_ORDER, i["severity"]),
            -rank(CONFIDENCE_ORDER, i["confidence"]),
            i["file"],
            i["line_start"],
        )
    )

    if args.limit:
        items = items[: args.limit]

    return items


def emit_jsonl(items, short_keys, out):
    for item in items:
        if short_keys:
            item = {SHORT_KEYS.get(k, k): v for k, v in item.items() if k in SHORT_KEYS or k == "why"}
        out.write(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n")


def emit_md(items, out):
    # Grouped by file; one bullet per finding. No chunk summaries, no
    # repeated boilerplate per line — this is the most token-dense form
    # for a text-reading agent since it drops JSON punctuation entirely.
    by_file = {}
    for item in items:
        by_file.setdefault(item["file"], []).append(item)

    for file_, group in by_file.items():
        out.write(f"## {file_}\n")
        for item in group:
            loc = f"{item['line_start']}-{item['line_end']}" if item["line_start"] else "min"
            flag = {True: " [ok]", False: " [UNVERIFIED]"}.get(item.get("verified"), "")
            out.write(
                f"- [{item['severity']}/{item['confidence']}] {item['category']} "
                f"L{loc}{flag}: {item['title']}\n"
                f"  ev: {item['evidence']}\n"
                f"  test: {item['test_idea']}\n"
            )
            if "why" in item:
                out.write(f"  why: {item['why']}\n")
        out.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="path to groq_findings.jsonl")
    parser.add_argument("--format", choices=["jsonl", "md"], default="jsonl")
    parser.add_argument("--min-severity", choices=SEVERITY_ORDER, default="info")
    parser.add_argument("--min-confidence", choices=CONFIDENCE_ORDER, default="low")
    parser.add_argument("--max-evidence-chars", type=int, default=160,
                        help="truncate evidence beyond this length (0 = no limit)")
    parser.add_argument("--keep-why", action="store_true",
                        help="include the model's reasoning field (usually the biggest field; "
                             "omit unless the downstream agent needs justification, not just leads)")
    parser.add_argument("--short-keys", action="store_true",
                        help="jsonl only: use 1-3 char keys (f, l0, l1, sev, conf, cat, t, ev, ti) "
                             "to shave repeated key-name tokens at scale")
    parser.add_argument("--limit", type=int, default=0,
                        help="keep only the top N findings after sorting (0 = no limit)")
    args = parser.parse_args()

    items = compact(args)

    if args.format == "jsonl":
        emit_jsonl(items, args.short_keys, sys.stdout)
    else:
        emit_md(items, sys.stdout)

    print(
        f"[compact] {len(items)} finding(s) emitted (format={args.format}, "
        f"short_keys={args.short_keys}, keep_why={args.keep_why})",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
