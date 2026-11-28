"""Score a Semgrep JSON run against a LOCKED answer key.

Refuses to run if truth/<name>.json doesn't match truth/LOCK.sha256
(the answer key is a check the builder can't edit).
Only security-category findings count (code-style rules are dropped by
category, a general rule, not tuned to any target).
Run: python3 -I scripts/score.py <name> <target_repo> <semgrep.json> <label> [--write]
"""
import hashlib, json, os, sys, collections

name, repo, run_path, label = sys.argv[1:5]
write = "--write" in sys.argv

truth_path = f"truth/{name}.json"
lock = dict(l.split()[::-1] for l in open("truth/LOCK.sha256") if l.strip())
digest = hashlib.sha256(open(truth_path, "rb").read()).hexdigest()
if lock.get(truth_path) != digest:
    sys.exit(f"ANSWER KEY CHANGED: {truth_path} sha256 {digest} != lock. Refusing to score.")

truth = json.load(open(truth_path))
tol = truth["tolerance_lines"]
T = truth["entries"]

def is_security(r):
    cat = (r.get("extra", {}).get("metadata", {}) or {}).get("category", "")
    return cat == "security"

raw = json.load(open(run_path))["results"]
F = []
for r in raw:
    if not is_security(r):
        continue
    p = r["path"]
    rel = os.path.relpath(p, repo) if os.path.isabs(p) else os.path.normpath(p)
    F.append({"file": rel, "line": r["start"]["line"], "rule": r["check_id"].split(".")[-1]})

near = lambda f, t: f["file"] == t["file"] and abs(f["line"] - t["line"]) <= tol
hitT = [t for t in T if any(near(f, t) for f in F)]
hitF = [f for f in F if any(near(f, t) for t in T)]
allC = sorted({c for t in T for c in t["challenges"]})
gotC = sorted({c for t in hitT for c in t["challenges"]})

res = {"label": label, "target": name, "target_commit": truth["commit"],
       "findings": len(F), "truth_lines": len(T),
       "recall_lines": round(len(hitT) / len(T), 3),
       "precision_floor": round(len(hitF) / max(1, len(F)), 3),
       "challenges_found": len(gotC), "challenges_total": len(allC),
       "detected": gotC, "missed": [c for c in allC if c not in gotC],
       "noisiest_rules": collections.Counter(f["rule"] for f in F).most_common(5),
       "rules_that_hit": collections.Counter(f["rule"] for f in hitF).most_common()}
print(json.dumps({k: res[k] for k in list(res)[:9]}, indent=1))
print("detected:", ", ".join(gotC))
print("missed:  ", ", ".join(res["missed"]))
print("noisiest:", res["noisiest_rules"])
print("hits by rule:", res["rules_that_hit"])
if write:
    json.dump(res, open(f"results/{name}_{label}.json", "w"), indent=1)
