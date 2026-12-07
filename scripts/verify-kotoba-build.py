#!/usr/bin/env python3
"""Verify checked-in Kotoba artifact source provenance."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "kotoba/src/kotoba/zap_proxy/plugin.cljc"
ARTIFACT = ROOT / "kotoba/build/plugin.mjs"
WASM = ROOT / "kotoba/build/plugin.wasm"
COMPONENT = ROOT / "kotoba/build/plugin.component.wasm"
GENERATED_DOC = ROOT / "docs/generated-artifacts.md"
GENERATED_START = "<!-- generated-artifact-verification:start -->"
GENERATED_END = "<!-- generated-artifact-verification:end -->"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact_digest(name: str) -> str:
    text = ARTIFACT.read_text(encoding="utf-8")
    match = re.search(rf"\b{name}:\"([0-9a-f]{{64}})\"", text)
    if match is None:
        raise SystemExit(f"FAIL: {name} missing from {ARTIFACT.relative_to(ROOT)}")
    return match.group(1)


def artifact_string(name: str) -> str:
    text = ARTIFACT.read_text(encoding="utf-8")
    match = re.search(rf"\b{name}:\"([^\"]+)\"", text)
    if match is None:
        raise SystemExit(f"FAIL: {name} missing from {ARTIFACT.relative_to(ROOT)}")
    return match.group(1)


def verification_block() -> str:
    return "\n".join(
        [
            GENERATED_START,
            "Exact working-tree output from `python3 scripts/verify-kotoba-build.py`:",
            "",
            "```text",
            f"source sha256          {sha256(SOURCE)}",
            f"plugin.mjs sha256      {sha256(ARTIFACT)}",
            f"plugin.wasm sha256     {sha256(WASM)}",
            f"component.wasm sha256  {sha256(COMPONENT)}",
            f"compiler version       {artifact_string('compilerVersion')}",
            "```",
            GENERATED_END,
        ]
    )


def update_document() -> None:
    text = GENERATED_DOC.read_text(encoding="utf-8")
    if GENERATED_START not in text or GENERATED_END not in text:
        raise SystemExit(
            f"FAIL: {GENERATED_DOC.relative_to(ROOT)} lacks generated verification markers"
        )
    pattern = re.compile(
        re.escape(GENERATED_START) + r".*?" + re.escape(GENERATED_END),
        re.DOTALL,
    )
    updated = pattern.sub(verification_block(), text, count=1)
    GENERATED_DOC.write_text(updated, encoding="utf-8")


def check_document() -> None:
    text = GENERATED_DOC.read_text(encoding="utf-8")
    expected = verification_block()
    matches = re.findall(
        re.escape(GENERATED_START) + r".*?" + re.escape(GENERATED_END),
        text,
        re.DOTALL,
    )
    if matches != [expected]:
        raise SystemExit(
            "FAIL: docs/generated-artifacts.md verification block is stale; "
            "run `python3 scripts/verify-kotoba-build.py --write-doc`"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-doc", action="store_true")
    args = parser.parse_args()

    for path in (SOURCE, ARTIFACT, WASM, COMPONENT):
        if not path.is_file():
            raise SystemExit(f"FAIL: missing generated artifact input {path.relative_to(ROOT)}")

    source_digest = sha256(SOURCE)
    recorded_source = artifact_digest("sourceDigest")
    if source_digest != recorded_source:
        raise SystemExit(
            "FAIL: plugin.mjs sourceDigest does not match plugin.cljc "
            f"({recorded_source} != {source_digest})"
        )

    expected_compiler = artifact_string("compilerVersion")
    if expected_compiler != "kotoba-compiler/1":
        raise SystemExit(f"FAIL: unexpected compiler version {expected_compiler}")

    if args.write_doc:
        update_document()
    else:
        check_document()

    print(f"plugin.cljc sha256: {source_digest}")
    print(f"plugin.mjs sha256: {sha256(ARTIFACT)}")
    print(f"plugin.wasm sha256: {sha256(WASM)}")
    print(f"plugin.component.wasm sha256: {sha256(COMPONENT)}")
    print("Kotoba artifact provenance: PASS")


if __name__ == "__main__":
    main()
