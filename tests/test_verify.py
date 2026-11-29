"""Synthetic fixtures for scripts/verify.py: one 'false' (dropped) and one 'kept' case per check.
Fixture code is written for these tests, not copied from any target."""
import importlib.util, json, os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts" / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


def run(tmp_path, files, finding, meta):
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    V._src_cache.clear()
    return V.verify_one(str(tmp_path), finding, meta)


XSS = {"cwe": ["CWE-79: XSS"], "category": "security"}
EVAL = {"cwe": ["CWE-95: Eval Injection"], "category": "security"}
PATH = {"cwe": ["CWE-22: Path Traversal"], "category": "security"}
POLL = {"cwe": ["CWE-915: Prototype"], "category": "security"}
SECRET = {"cwe": ["CWE-798: Hard-coded Credentials"], "category": "security"}


def test_vendor_drop_and_keep(tmp_path):
    lib = "/**\n * @license MIT\n */\n" + "var x = 1;\n" * 10050
    r = run(tmp_path, {"lib.js": lib}, {"file": "lib.js", "line": 500, "rule": "r"}, POLL)
    assert r["check_id"] == "V-VENDOR"
    own = "import a from './a'\n" + "var x = 1;\n" * 10050
    r = run(tmp_path, {"own.js": own}, {"file": "own.js", "line": 500, "rule": "r"}, POLL)
    assert r["label"] == "unsure"


def test_const_drop_and_keep(tmp_path):
    ok = "const ops = ['+', '-']\nconst a = Math.floor(Math.random() * 9)\nconst op = ops[Math.floor(Math.random() * 2)]\nconst e = a.toString() + op + '1'\nconst r = eval(e)\n"
    r = run(tmp_path, {"a.ts": ok}, {"file": "a.ts", "line": 5, "rule": "eval"}, EVAL)
    assert r["check_id"] == "V-CONST"
    bad = "function f (req) {\n  const e = req.query.x + '1'\n  return eval(e)\n}\n"
    r = run(tmp_path, {"b.ts": bad}, {"file": "b.ts", "line": 3, "rule": "eval"}, EVAL)
    assert r["label"] == "unsure"


def test_const_never_applies_to_secret_rules(tmp_path):
    src = "const k = crypto.createHmac('sha256', 'hardcoded')\n"
    r = run(tmp_path, {"c.ts": src}, {"file": "c.ts", "line": 1, "rule": "hmac"}, SECRET)
    assert r["label"] == "unsure"


def test_callsites_drop_and_keep(tmp_path):
    lib = "export const fmt = (name: string) => {\n  console.log('x ' + name)\n}\n"
    use_ok = "fmt('alpha')\nfmt('beta')\n"
    r = run(tmp_path, {"lib.ts": lib, "use.ts": use_ok}, {"file": "lib.ts", "line": 2, "rule": "fs"},
            {"cwe": ["CWE-134: format"]})
    assert r["check_id"] == "V-CALLSITES"
    use_bad = "fmt('alpha')\nfmt(req.body.n)\n"
    r = run(tmp_path, {"lib.ts": lib, "use.ts": use_bad}, {"file": "lib.ts", "line": 2, "rule": "fs"},
            {"cwe": ["CWE-134: format"]})
    assert r["label"] == "unsure"


def test_guard_drop_and_keep(tmp_path):
    ok = "const file = params.file\nif (!file.includes('/')) {\n  res.sendFile(path.resolve('d/', file))\n}\n"
    r = run(tmp_path, {"g.ts": ok}, {"file": "g.ts", "line": 3, "rule": "sendfile"}, PATH)
    assert r["check_id"] == "V-GUARD"
    bad = "const file = params.file\nres.sendFile(path.resolve('d/', file))\n"
    r = run(tmp_path, {"h.ts": bad}, {"file": "h.ts", "line": 2, "rule": "sendfile"}, PATH)
    assert r["label"] == "unsure"


def test_rawtext_drop_and_keep(tmp_path):
    ok = "html\n  body\n    script.\n      if (a != 2) {\n      }\n"
    r = run(tmp_path, {"v.pug": ok}, {"file": "v.pug", "line": 4, "rule": "unescape"}, XSS)
    assert r["check_id"] == "V-RAWTEXT"
    bad = "html\n  body\n    p!= userBio\n"
    r = run(tmp_path, {"w.pug": bad}, {"file": "w.pug", "line": 3, "rule": "unescape"}, XSS)
    assert r["label"] == "unsure"


def test_readonly_drop_and_keep(tmp_path):
    ok = "function get (o, keys) {\n  let v = o\n  for (const k of keys) {\n    v = v[k]\n  }\n  return v\n}\n"
    r = run(tmp_path, {"p.ts": ok}, {"file": "p.ts", "line": 4, "rule": "loop"}, POLL)
    assert r["check_id"] == "V-READONLY"
    bad = "function set (o, keys, val) {\n  let v = o\n  for (const k of keys) {\n    v = v[k]\n    v[k] = val\n  }\n}\n"
    r = run(tmp_path, {"q.ts": bad}, {"file": "q.ts", "line": 4, "rule": "loop"}, POLL)
    assert r["label"] == "unsure"


def test_verifier_never_reads_answer_key():
    src = (ROOT / "scripts" / "verify.py").read_text()
    code = src.split('"""', 2)[2]  # skip the docstring
    for banned in ("truth/", "LOCK.sha256", "labels/", "progress/", "_v1.json", "_v0.json"):
        assert banned not in code, banned
