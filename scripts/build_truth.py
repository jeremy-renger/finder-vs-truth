"""Freeze the answer key for a target repo ONCE. Writes truth/<name>.json.

Ground truth = lines the target's authors tagged `vuln-code-snippet vuln-line`.
Documented exclusions (decided before any v1 rule was written):
  - data/static/codefixes/ : fix variants, not the running app
  - lib/codingChallenges.ts : the app's own tag-parsing code (regex/string
    literals that contain the tag), not vulnerabilities
Run: python3 -I scripts/build_truth.py <target_repo> <name> <commit>
"""
import json, os, re, sys

repo, name, commit = sys.argv[1], sys.argv[2], sys.argv[3]
EXCLUDE_DIRS = {"node_modules", ".git", "codefixes", "test"}
EXCLUDE_FILES = {"lib/codingChallenges.ts"}
TAG = re.compile(r"vuln-code-snippet vuln-line ([\w ]+)")

entries = []
for root, dirs, files in os.walk(repo):
    dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
    for f in sorted(files):
        if not f.endswith((".ts", ".js")):
            continue
        rel = os.path.relpath(os.path.join(root, f), repo)
        if rel in EXCLUDE_FILES:
            continue
        with open(os.path.join(root, f), encoding="utf-8", errors="ignore") as fh:
            for i, line in enumerate(fh, 1):
                m = TAG.search(line)
                if m:
                    entries.append({"file": rel, "line": i, "challenges": m.group(1).split()})

out = {"target": name, "commit": commit, "tolerance_lines": 2,
       "exclusions": sorted(EXCLUDE_FILES) + ["dir:codefixes", "dir:test"],
       "entries": entries}
os.makedirs("truth", exist_ok=True)
path = f"truth/{name}.json"
with open(path, "w") as fh:
    json.dump(out, fh, indent=1, sort_keys=True)
print(f"{path}: {len(entries)} vuln lines, {len({e['file'] for e in entries})} files, "
      f"{len({c for e in entries for c in e['challenges']})} challenges")
