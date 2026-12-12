#!/usr/bin/env python3
"""
Operator Board checker — Layer 5

Walks an export (or board.json) and a local folder of artifacts.
Reports which referenced hashes are present and which are absent.
Does not decide whether the chain is valid — that is still /verify or export.py.

Usage:
  python3 check_refs.py [board.json or export/billboard-static.json] [artifacts_dir]

If no args: looks for board.json and ./artifacts
"""

import json
import hashlib
import sys
from pathlib import Path

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def load_entries(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and "entries" in data:
        return data["entries"]
    raise ValueError("unrecognized board format")

def main():
    board_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("board.json")
    artifacts_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("artifacts")

    if not board_path.exists():
        print(f"Board not found: {board_path}")
        sys.exit(1)

    entries = load_entries(board_path)
    print(f"Board: {board_path}  ({len(entries)} entries)")
    print(f"Artifacts: {artifacts_dir}")
    print()

    # Index local files by hash
    file_hashes = {}
    if artifacts_dir.exists():
        for p in artifacts_dir.rglob("*"):
            if p.is_file():
                try:
                    file_hashes[sha256_file(p)] = p
                except Exception:
                    pass

    referenced = set()
    present = []
    absent = []

    for entry in entries:
        for ref in entry.get("refs") or []:
            h = ref.get("hash", "").lower()
            if not h:
                continue
            referenced.add(h)
            if h in file_hashes:
                present.append((entry["id"], ref, file_hashes[h]))
            else:
                absent.append((entry["id"], ref))

    print(f"Referenced hashes: {len(referenced)}")
    print(f"  present: {len(present)}")
    print(f"  absent:  {len(absent)}")
    print()

    if present:
        print("PRESENT")
        for eid, ref, path in present:
            print(f"  entry {eid}  {ref['kind']}:{ref['id']}  →  {path}")
        print()

    if absent:
        print("ABSENT")
        for eid, ref in absent:
            print(f"  entry {eid}  {ref['kind']}:{ref['id']}  hash={ref['hash'][:12]}…")
        print()

    # Unreferenced files
    unreferenced = [p for h, p in file_hashes.items() if h not in referenced]
    if unreferenced:
        print(f"UNREFERENCED files in {artifacts_dir}: {len(unreferenced)}")
        for p in sorted(unreferenced)[:20]:
            print(f"  {p}")
        if len(unreferenced) > 20:
            print(f"  … and {len(unreferenced)-20} more")

    print()
    print("Chain validity is not decided here. Run export.py or GET /verify for that.")

if __name__ == "__main__":
    main()
