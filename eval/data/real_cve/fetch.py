#!/usr/bin/env python3
"""Fetches (or re-verifies) the real-world CVE ground-truth fixture files (TRUTH-01, Phase 7).

This script is the *only* place in this feature that touches the network — Principle IV (air-
gapped engine) and TRUTH-05 ("no network during the scoring run itself once pins are fetched")
both require every other path (`real_cve.py`, `flowscope scan`, `flowscope compare`) to run
fully offline against the files this script already materialized under `fixtures/`.

It fetches each `manifest.json` entry's single named file at its pinned `vuln_commit` and
`fix_commit` directly from `raw.githubusercontent.com` (no `git clone`, so no other file or
history from the upstream repository is ever downloaded or vendored) and writes it to
`fixtures/<language>/{vuln,fix}/<id>/<basename>`.

Usage:
    python3 fetch.py            # re-fetch and overwrite every fixture
    python3 fetch.py --check    # fetch to memory and diff against the committed fixture,
                                 # without writing (fails if upstream content drifted)

Every repository this script fetches from was already licence-checked (see
THIRD_PARTY_NOTICES.md) before its fixture was first committed; this script does not re-check
licences, it only re-fetches already-approved files.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
_MANIFEST_PATH = os.path.join(_HERE, "manifest.json")


def load_manifest() -> dict:
    with open(_MANIFEST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _raw_url(repository: str, commit: str, file_path: str) -> str:
    # repository is "https://github.com/<owner>/<repo>.git"
    owner_repo = repository.removeprefix("https://github.com/").removesuffix(".git")
    return f"https://raw.githubusercontent.com/{owner_repo}/{commit}/{file_path}"


def fetch_bytes(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - trusted raw.githubusercontent.com
        return resp.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fetch and diff against the committed fixture without writing",
    )
    args = parser.parse_args(argv)

    manifest = load_manifest()
    drifted: list[str] = []
    for entry in manifest["entries"]:
        for commit_key, fixture_key in (
            ("vuln_commit", "fixture_path"),
            ("fix_commit", "fixture_fix_path"),
        ):
            url = _raw_url(entry["repository"], entry[commit_key], entry["file"])
            fixture_path = os.path.join(_HERE, "fixtures", entry[fixture_key])
            print(f"[{entry['id']}] {commit_key}: {url}")
            content = fetch_bytes(url)
            if args.check:
                with open(fixture_path, "rb") as f:
                    committed = f.read()
                if content != committed:
                    drifted.append(fixture_path)
                    print(f"  DRIFT: {fixture_path} no longer matches upstream at this commit")
            else:
                os.makedirs(os.path.dirname(fixture_path), exist_ok=True)
                with open(fixture_path, "wb") as f:
                    f.write(content)
                print(f"  wrote {fixture_path} ({len(content)} bytes)")

    if args.check and drifted:
        print(f"\n{len(drifted)} fixture(s) drifted from the pinned commit's upstream content.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
