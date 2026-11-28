"""Ratchet: a new version must not lower recall or precision vs the best so far,
and must raise at least one. Exit 1 = revert the change.
Run: python3 -I scripts/ratchet.py results/<name>_<new>.json results/<name>_<best>.json
"""
import json, sys
new, best = (json.load(open(p)) for p in sys.argv[1:3])
r = (new["recall_lines"], best["recall_lines"])
p = (new["precision_floor"], best["precision_floor"])
print(f"recall {r[1]:.1%} -> {r[0]:.1%} | precision floor {p[1]:.1%} -> {p[0]:.1%}")
if r[0] < r[1] or p[0] < p[1]:
    sys.exit("RATCHET FAIL: a metric went down. Revert or fix.")
if r[0] == r[1] and p[0] == p[1]:
    sys.exit("RATCHET FAIL: no improvement. Not worth merging.")
print("RATCHET PASS")
