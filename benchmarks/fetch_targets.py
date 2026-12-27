#!/usr/bin/env python3
"""Fetch pinned benchmark repositories into benchmarks/repos/."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys


def main() -> int:
    bench_dir = pathlib.Path(__file__).resolve().parent
    manifest = json.loads((bench_dir / "targets.json").read_text(encoding="utf-8"))
    repos_dir = bench_dir / "repos"
    repos_dir.mkdir(parents=True, exist_ok=True)
    requested = set(sys.argv[1:])
    for entry in manifest["targets"]:
        tid = entry["id"]
        if requested and tid not in requested:
            continue
        dest = repos_dir / tid
        if dest.exists():
            print(f"[skip] {tid} already exists at {dest}")
            continue
        print(f"[fetch] {tid} ({entry['ref']}) -> {dest}")
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", entry["repo_url"]], check=True)
        subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", entry["ref"]], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
