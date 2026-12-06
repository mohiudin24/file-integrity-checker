# File Integrity Checker

A beginner digital forensics project in Python. It checks if your files have been changed, deleted, or added, using SHA-256 hashes.

**Built by:** Ghulam Mohiuddin, BSc (Hons) Computer Science (Cybersecurity) with specialism in Digital Forensics, Asia Pacific University

**Level:** First-year beginner. Uses only files, loops, functions, dictionaries and `hashlib`, the same Python you learn in your first year.

## What it does

- Creates a baseline: a trusted record of what your files looked like, stored as SHA-256 hashes in `baseline.json`
- Verifies files later against that baseline
- Reports each file as OK, CHANGED, MISSING, or NEW
- Works on any folder, with any file type

A SHA-256 hash is like a fingerprint for a file. Even one small change creates a completely different hash, so you can spot changes you did not expect.

## How to run it

No extra libraries needed. Python 3 is the only requirement.

```bash
# Step 1: Make a baseline of the sample files
python3 file_integrity_checker.py create --folder sample_files

# Step 2: Check them, nothing has changed yet
python3 file_integrity_checker.py verify --folder sample_files

# Step 3: Change a file, then check again to see it flagged
echo "I changed this." >> sample_files/notes.txt
python3 file_integrity_checker.py verify --folder sample_files
```

You can use your own folder too:

```bash
python3 file_integrity_checker.py create --folder my_notes --baseline my_baseline.json
python3 file_integrity_checker.py verify --folder my_notes --baseline my_baseline.json
```

## Example output

First check, nothing changed:

```
File Integrity Check
Folder:   sample_files
Baseline: baseline.json
OK      (2 file(s) unchanged)
Result: All files match the baseline. Nothing changed.
```

After changing `notes.txt`:

```
CHANGED: notes.txt - this file was modified
Result: 1 changed, 0 missing, 0 new.
```

## How it works

1. **Hashing:** It reads each file in small chunks and creates a SHA-256 hash with Python's `hashlib`.
2. **Baseline:** It saves those hashes in `baseline.json`. This is your trusted record.
3. **Verify:** It hashes the files again and compares the new hashes to the baseline, file by file.
4. **Report:** It sorts every file into OK, CHANGED, MISSING, or NEW.

## Files

- `file_integrity_checker.py` - the checker, all the code is in this one file
- `sample_files/notes.txt` and `sample_files/plan.txt` - two small sample files to practise on
- `README.md` - this file
- `requirements.txt` - no extra libraries needed, Python standard library only

`baseline.json` is created when you run the `create` command. Do not commit a real baseline with sensitive files to a public repo.

## What I learned building this

- How SHA-256 hashing works and why it matters in forensics
- How to read files safely in chunks, so large files work too
- How to store data in JSON and compare it later
- The forensics idea of a trusted baseline and chain of custody: a changed file is a clue to investigate, not proof of an attack on its own

## For LinkedIn

**Project title:** File Integrity Checker

**Description to paste on LinkedIn:**
Built a file integrity checker in Python for digital forensics. It creates a SHA-256 baseline of a folder, then verifies files later and reports them as OK, CHANGED, MISSING, or NEW. Built with only Python basics and hashlib, no external libraries. Tested by changing a sample file and confirming it was flagged as CHANGED.

**Skills:** Python, Digital Forensics, SHA-256, Hashing, File Integrity
