# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare offline source snapshots against pins. Optionally check public Git trees."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def blob_id(raw):
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()


def verify(remote=False):
    pins = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    paths = set()
    for dep in pins["forks"]:
        name, commit = dep["repo"], dep["commit"]
        if remote:
            with urlopen(f"https://api.github.com/repos/{name}/git/trees/{commit}?recursive=1", timeout=30) as r:
                data = json.load(r)
            if data["truncated"]:
                raise ValueError(f"truncated Git tree for {name}")
            tree = {row["path"]: row["sha"] for row in data["tree"] if row["type"] == "blob"}
        for file in dep["files"]:
            path = ROOT / file["local"]
            raw = path.read_bytes().replace(b"\r\n", b"\n")
            if hashlib.sha256(raw).hexdigest() != file["sha256"] or blob_id(raw) != file["git_blob"]:
                raise ValueError(f"changed vendored source {path}")
            if remote and tree.get(file["upstream"]) != file["git_blob"]:
                raise ValueError(f"{path} differs from public commit {commit}")
            paths.add(path)
        print(f"{name} at {commit[:12]}   {len(dep['files'])} files")
    missing = [p for p in (ROOT / "vendor").rglob("*") if p.is_file() and
               "__pycache__" not in p.parts and p not in paths and p != ROOT / "vendor/__init__.py"]
    if missing:
        raise ValueError(f"untracked source snapshots: {missing}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--remote", action="store_true", help="also verify the three published fork trees through GitHub")
    verify(p.parse_args().remote)
