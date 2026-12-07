#!/usr/bin/env python3
"""Summarize a TruffleHog JSON-lines export without printing raw findings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("export", type=Path)
    parser.add_argument("--reject-unverified", action="store_true")
    args = parser.parse_args()

    findings = []
    for line_number, line in enumerate(args.export.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            finding = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"FAIL: malformed TruffleHog JSON at line {line_number}: {exc}")
            return 1
        if not isinstance(finding, dict):
            print(f"FAIL: non-object TruffleHog result at line {line_number}")
            return 1
        findings.append(finding)

    verified = sum(finding.get("Verified") is True for finding in findings)
    unverified = len(findings) - verified
    print(f"TruffleHog findings: {len(findings)} total, {verified} verified, {unverified} unverified")
    for finding in findings:
        detector = finding.get("DetectorName", "unknown")
        state = "verified" if finding.get("Verified") is True else "unverified"
        metadata = finding.get("SourceMetadata", {}).get("Data", {})
        location = metadata.get("Git") or metadata.get("Filesystem") or {}
        file_name = location.get("file", "unknown")
        line = location.get("line", "?")
        commit = location.get("commit", "")
        suffix = f" commit={commit}" if commit else ""
        print(f"- {detector} [{state}] {file_name}:{line}{suffix}")

    if args.reject_unverified and unverified:
        print("FAIL: TruffleHog reported findings; review and scope the exception before merging")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
