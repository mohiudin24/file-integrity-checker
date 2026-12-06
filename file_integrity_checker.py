#!/usr/bin/env python3
"""
File Integrity Checker - Beginner Digital Forensics Project
Built by Ghulam Mohiuddin | BSc Cybersecurity (Digital Forensics), APU
First-year level: uses only files, loops, functions, dictionaries and hashlib.

WHAT IT DOES:
    Checks if your files have been changed, deleted, or added.
    This is the same basic idea used in digital forensics and
    in real file-integrity monitoring tools.

HOW IT WORKS (in simple words):
    1. It reads a file and creates a SHA-256 hash for it.
       A hash is like a fingerprint for a file. Even one small
       change in the file creates a completely different hash.
    2. In "create" mode, it saves those fingerprints in a file
       called baseline.json. This is your trusted record.
    3. In "verify" mode, it makes new fingerprints and compares
       them to the baseline. If a hash is different, the file changed.

HOW TO RUN IT:
    # Step 1: make a baseline of the files you want to watch
    python3 file_integrity_checker.py create --folder sample_files

    # Step 2: check them later, nothing has changed yet
    python3 file_integrity_checker.py verify --folder sample_files

    # Step 3: change a file, then verify again to see it flagged
    python3 file_integrity_checker.py verify --folder sample_files

    # You can also use your own folder, and your own baseline file
    python3 file_integrity_checker.py create --folder my_notes --baseline my_baseline.json
    python3 file_integrity_checker.py verify --folder my_notes --baseline my_baseline.json

No extra libraries needed - only Python's built-in hashlib, json and pathlib.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path


def compute_sha256(file_path):
    """
    Read a file in small chunks and return its SHA-256 hash.
    Reading in chunks means it also works for large files.
    """
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def get_files_in_folder(folder):
    """Return a sorted list of all files in a folder, ignoring the baseline file itself."""
    folder_path = Path(folder)
    if not folder_path.is_dir():
        print(f"Error: '{folder}' is not a folder. Check the path.")
        sys.exit(1)

    files = []
    for file_path in sorted(folder_path.rglob("*")):
        if file_path.is_file() and file_path.name != "baseline.json":
            files.append(file_path)
    return files


def create_baseline(folder, baseline_file):
    """Create a baseline: hash every file and save the hashes to a JSON file."""
    files = get_files_in_folder(folder)
    if not files:
        print(f"No files found in '{folder}'.")
        return

    baseline = {}
    print(f"Creating baseline for {len(files)} file(s) in '{folder}'...")
    print("-" * 60)

    for file_path in files:
        file_hash = compute_sha256(file_path)
        # Save the path relative to the folder, so the baseline still works if you move the folder
        relative_path = str(file_path.relative_to(folder))
        baseline[relative_path] = file_hash
        print(f"  {relative_path} -> {file_hash[:16]}...")

    with open(baseline_file, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2)

    print("-" * 60)
    print(f"Baseline saved to {baseline_file}")
    print("Keep this file safe. It is your trusted record of what the files looked like.")


def verify_baseline(folder, baseline_file):
    """Verify files against a baseline and report OK, CHANGED, MISSING or NEW."""
    baseline_path = Path(baseline_file)
    if not baseline_path.exists():
        print(f"Error: baseline file '{baseline_file}' not found.")
        print("Run 'create' first to make a baseline.")
        sys.exit(1)

    with open(baseline_path, encoding="utf-8") as f:
        baseline = json.load(f)

    files = get_files_in_folder(folder)
    current = {}
    for file_path in files:
        relative_path = str(file_path.relative_to(folder))
        current[relative_path] = compute_sha256(file_path)

    ok_count = 0
    changed = []
    missing = []
    new_files = []

    for name, saved_hash in baseline.items():
        if name not in current:
            missing.append(name)
        elif current[name] != saved_hash:
            changed.append(name)
        else:
            ok_count += 1

    for name in current:
        if name not in baseline:
            new_files.append(name)

    print("=" * 60)
    print("File Integrity Check")
    print("=" * 60)
    print(f"Folder:   {folder}")
    print(f"Baseline: {baseline_file}")
    print("-" * 60)

    if ok_count:
        print(f"OK      ({ok_count} file(s) unchanged)")
    for name in changed:
        print(f"CHANGED: {name} - this file was modified")
    for name in missing:
        print(f"MISSING: {name} - this file was deleted or moved")
    for name in new_files:
        print(f"NEW:     {name} - this file was not in the baseline")

    print("-" * 60)
    if not changed and not missing and not new_files:
        print("Result: All files match the baseline. Nothing changed.")
    else:
        print(f"Result: {len(changed)} changed, {len(missing)} missing, {len(new_files)} new.")
        print("In forensics, a changed file is a clue to investigate, not proof of an attack on its own.")


def main():
    parser = argparse.ArgumentParser(
        description="Check if files have changed, using SHA-256 hashes. First make a baseline, then verify against it."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create", help="Create a baseline of file hashes")
    create_parser.add_argument("--folder", required=True, help="Folder to watch, e.g. sample_files")
    create_parser.add_argument("--baseline", default="baseline.json", help="Baseline file to save (default: baseline.json)")

    verify_parser = subparsers.add_parser("verify", help="Verify files against a baseline")
    verify_parser.add_argument("--folder", required=True, help="Folder to check, e.g. sample_files")
    verify_parser.add_argument("--baseline", default="baseline.json", help="Baseline file to check against (default: baseline.json)")

    args = parser.parse_args()

    if args.command == "create":
        create_baseline(args.folder, args.baseline)
    elif args.command == "verify":
        verify_baseline(args.folder, args.baseline)


if __name__ == "__main__":
    main()
