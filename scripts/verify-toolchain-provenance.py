#!/usr/bin/env python3
"""Verify the Kotoba test toolchain and scanner component pins."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
NOTICE = ROOT / "THIRD_PARTY_NOTICES.md"
DEPS = ROOT / "deps.edn"
NBB = ROOT / "nbb.edn"

COMPONENT_SHA = "4bf68e1a1b205674c70f386d59e430801fae3572"
LAUNCHER_SHA = "079843227f637edf295c1a52d66788840363e59c"
ENGINE_SHA = "1675e6aab65d5a99e37840cc5012bc2eca6f4a07"
KOTOBA_URL = "https://github.com/kotoba-lang/kotoba.git"
ENGINE_URL = "https://github.com/kotoba-lang/org-babashka-nbb.git"
KOTOBA_LICENSE_SHA = "c95bae1d1ce0235ecccd3560b772ec1efb97f348a79f0fbe0a634f0c2ccefe2c"
ENGINE_LICENSE_SHA = "cc07bd2bd6ba843a9a2865ed891d5a3b5835a64bab6fa90945403ee53965d46f"

COMPONENT_LICENSES = {
    "lib/kotoba.bytes/LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "lib/kotoba.test/LICENSE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "lib/kotoba.edn/LICENSE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "lib/kotoba.text/LICENSE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "lib/kotoba.fs/LICENSE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
}

COMPONENT_ROOTS = {
    "io.github.kotoba-lang/bytes": "lib/kotoba.bytes/src",
    "io.github.kotoba-lang/test": "lib/kotoba.test/src",
    "io.github.kotoba-lang/edn": "lib/kotoba.edn/src",
    "io.github.kotoba-lang/text": "lib/kotoba.text/src",
    "io.github.kotoba-lang/fs": "lib/kotoba.fs/src",
}

COMPONENT_PACKAGE_ROOTS = {
    "io.github.kotoba-lang/bytes": "lib/kotoba.bytes",
    "io.github.kotoba-lang/test": "lib/kotoba.test",
    "io.github.kotoba-lang/edn": "lib/kotoba.edn",
    "io.github.kotoba-lang/text": "lib/kotoba.text",
    "io.github.kotoba-lang/fs": "lib/kotoba.fs",
}

REQUIRED_NAMESPACES = {
    "kotoba.test": "io.github.kotoba-lang/test",
    "kotoba.lang.edn": "io.github.kotoba-lang/edn",
    "kotoba.lang.fs": "io.github.kotoba-lang/fs",
    "kotoba.lang.fs-host": "io.github.kotoba-lang/fs",
    "kotoba.lang.text": "io.github.kotoba-lang/text",
    "kotoba.bytes": "io.github.kotoba-lang/bytes",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args: str, cwd: Path) -> str:
    try:
        completed = subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise SystemExit(
            f"FAIL: command failed ({exc.returncode}): {' '.join(args)}"
            + (f"\n{detail}" if detail else "")
        ) from exc
    return completed.stdout


def git_blob(repo: Path, commit: str, path: str) -> bytes:
    return subprocess.run(
        ("git", "-C", str(repo), "show", f"{commit}:{path}"),
        capture_output=True,
        check=True,
    ).stdout


def init_repository(destination: Path) -> None:
    command("git", "init", "-q", str(destination), cwd=ROOT)


def fetch_commit(
    url: str,
    commit: str,
    destination: Path,
    *,
    shallow: bool = True,
) -> None:
    fetch = ["git", "fetch", "-q"]
    if shallow:
        fetch.append("--depth=1")
    command(*fetch, url, commit, cwd=destination)
    command("git", "checkout", "-q", "FETCH_HEAD", cwd=destination)
    actual = command("git", "rev-parse", "HEAD", cwd=destination).strip()
    if actual != commit:
        raise SystemExit(f"FAIL: {url} checked out {actual}, expected {commit}")


def component_manifest(path: Path, *, nbb: bool) -> dict[str, tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    found: dict[str, tuple[str, str]] = {}
    pattern = re.compile(
        r"(io\.github\.kotoba-lang/(?:bytes|test|edn|text|fs))\s+"
        r"\{:git/url\s+\"([^\"]+)\"\s+"
        r":git/sha\s+\"([0-9a-f]{40})\"\s+"
        r":deps/root\s+\"([^\"]+)\"\}",
        re.DOTALL,
    )
    for lib, url, commit, root in pattern.findall(text):
        found[lib] = (url, commit)
        # Both project manifests select package roots. The kbb dependency
        # resolver then applies each component's own :paths (normally "src").
        expected_root = COMPONENT_PACKAGE_ROOTS[lib]
        if root != expected_root:
            raise SystemExit(f"FAIL: {path.name} maps {lib} to {root}, expected {expected_root}")
    expected = (
        set(COMPONENT_ROOTS)
        if nbb
        else set(COMPONENT_ROOTS) - {"io.github.kotoba-lang/fs"}
    )
    if set(found) != expected:
        raise SystemExit(
            f"FAIL: {path.name} component set {sorted(found)} != {sorted(expected)}"
        )
    for lib, (url, commit) in found.items():
        if url != KOTOBA_URL or commit != COMPONENT_SHA:
            raise SystemExit(f"FAIL: {path.name} {lib} is {url}@{commit}")
    return found


def required_namespaces() -> set[str]:
    namespaces: set[str] = set()
    for path in (ROOT / "test").rglob("*.cljc"):
        text = path.read_text(encoding="utf-8")
        for ns in REQUIRED_NAMESPACES:
            if re.search(rf"\[{re.escape(ns)}(?:\s|\])", text):
                namespaces.add(ns)
    return namespaces


def verify_ci_constants() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    expected_lines = (
        f"fetch -q --depth 1 {KOTOBA_URL}",
        LAUNCHER_SHA,
        f"fetch -q --depth 1 {ENGINE_URL}",
        ENGINE_SHA,
        'cp nbb.edn "$RUNNER_TEMP/kbb/kotoba/nbb.edn"',
        'ZAP_PROXY_REPO_ROOT="$PWD" kbb -M:test',
        "python3 scripts/verify-toolchain-provenance.py",
    )
    for line in expected_lines:
        if line not in text:
            raise SystemExit(f"FAIL: .github/workflows/ci.yml lacks {line!r}")


def verify_notice(repo: Path) -> None:
    text = NOTICE.read_text(encoding="utf-8")
    for value in (COMPONENT_SHA, LAUNCHER_SHA, ENGINE_SHA, KOTOBA_URL, ENGINE_URL):
        if value not in text:
            raise SystemExit(f"FAIL: THIRD_PARTY_NOTICES.md lacks {value}")

    for commit, path, expected in (
        (LAUNCHER_SHA, "LICENSE", KOTOBA_LICENSE_SHA),
        (COMPONENT_SHA, "LICENSE", KOTOBA_LICENSE_SHA),
    ):
        actual = hashlib.sha256(git_blob(repo, commit, path)).hexdigest()
        if actual != expected:
            raise SystemExit(f"FAIL: kotoba {path} at {commit} has sha256 {actual}")

    for path, expected in COMPONENT_LICENSES.items():
        actual = hashlib.sha256(git_blob(repo, COMPONENT_SHA, path)).hexdigest()
        if actual != expected:
            raise SystemExit(f"FAIL: {path} at {COMPONENT_SHA} has sha256 {actual}, expected {expected}")
        if actual not in text:
            raise SystemExit(f"FAIL: THIRD_PARTY_NOTICES.md lacks license hash {actual}")


def verify_manifest_and_namespaces() -> None:
    dep_map = component_manifest(DEPS, nbb=False)
    nbb_map = component_manifest(NBB, nbb=True)
    if set(nbb_map) != set(COMPONENT_ROOTS):
        raise SystemExit("FAIL: nbb.edn must pin every scanner test component")
    if set(dep_map) != set(COMPONENT_ROOTS) - {"io.github.kotoba-lang/fs"}:
        raise SystemExit("FAIL: deps.edn JVM graph has an unexpected component set")
    for lib in dep_map:
        if dep_map[lib] != nbb_map[lib]:
            raise SystemExit(f"FAIL: deps.edn and nbb.edn pins differ for {lib}")

    found_namespaces = required_namespaces()
    reporter = ROOT / "test/kotoba/zap_proxy/coverage_test.cljc"
    reporter_text = reporter.read_text(encoding="utf-8")
    required_namespace_set = {
        "kotoba.test",
        "kotoba.lang.edn",
        "kotoba.lang.fs",
        "kotoba.lang.fs-host",
    }
    for namespace in required_namespace_set:
        lib = REQUIRED_NAMESPACES[namespace]
        if namespace not in found_namespaces:
            raise SystemExit(
                "FAIL: scanner tests do not visibly require the expected Kotoba namespace "
                f"{namespace}"
            )
        if lib == "io.github.kotoba-lang/fs" and namespace not in reporter_text:
            raise SystemExit(
                f"FAIL: coverage-test reporter entrance does not require {namespace}"
            )
    unknown = set(found_namespaces) - set(REQUIRED_NAMESPACES)
    if unknown:
        raise SystemExit(f"FAIL: unmapped Kotoba test namespaces: {sorted(unknown)}")


def verify_classpath(
    kotoba: Path,
    engine: Path,
    classpath_components: dict[str, str],
) -> None:
    command("cp", str(NBB), str(kotoba / "nbb.edn"), cwd=ROOT)
    subprocess.run(
        ("npm", "install", "--ignore-scripts", "--no-save", "import-meta-resolve@4.2.0"),
        cwd=engine,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    env = dict(os.environ)
    env.update(
        PATH=f"{kotoba / 'bin'}:{Path('/usr/bin').as_posix()}:{env.get('PATH', '')}",
        KBB_ENGINE=str(engine / "cli.js"),
        KBB_STDLIB_ROOT=str(kotoba),
        KBB_CACHE_DIR=tempfile.mkdtemp(prefix="kbb-provenance-"),
    )
    try:
        completed = subprocess.run(
            (str(kotoba / "bin/kbb"), "-Spath", "-M:test"),
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise SystemExit(
            f"FAIL: kbb -Spath failed ({exc.returncode})"
            + (f"\n{detail}" if detail else "")
        ) from exc
    roots = completed.stdout.strip().split(":")
    for lib, expected_root in classpath_components.items():
        needle = f"/{lib}/{COMPONENT_SHA}/{expected_root}"
        matching = [root for root in roots if needle in root]
        if len(matching) != 1:
            raise SystemExit(f"FAIL: classpath has {len(matching)} roots for {lib}@{COMPONENT_SHA}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-classpath", action="store_true")
    args = parser.parse_args()

    verify_ci_constants()
    verify_manifest_and_namespaces()
    dep_map = component_manifest(DEPS, nbb=False)
    classpath_components = {lib: COMPONENT_ROOTS[lib] for lib in dep_map}
    with tempfile.TemporaryDirectory(prefix="kotoba-provenance-") as kotoba_dir, \
         tempfile.TemporaryDirectory(prefix="engine-provenance-") as engine_dir:
        kotoba = Path(kotoba_dir)
        engine = Path(engine_dir)
        init_repository(kotoba)
        init_repository(engine)
        fetch_commit(KOTOBA_URL, COMPONENT_SHA, kotoba)
        fetch_commit(KOTOBA_URL, LAUNCHER_SHA, kotoba)
        verify_notice(kotoba)
        fetch_commit(ENGINE_URL, ENGINE_SHA, engine, shallow=False)
        if sha256(engine / "LICENSE") != ENGINE_LICENSE_SHA:
            raise SystemExit("FAIL: engine LICENSE differs from the noticed EPL-1.0 bytes")
        if args.verify_classpath:
            verify_classpath(kotoba, engine, classpath_components)

    print(f"component commit: {COMPONENT_SHA}")
    print(f"toolchain launcher commit: {LAUNCHER_SHA}")
    print(f"toolchain engine commit: {ENGINE_SHA}")
    print(f"required scanner namespaces: {', '.join(sorted(required_namespaces()))}")
    print("Kotoba toolchain provenance: PASS")


if __name__ == "__main__":
    main()
