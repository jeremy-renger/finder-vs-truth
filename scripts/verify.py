"""v2 verifier: label every security finding true / false / unsure, with evidence.

Default is KEEP. A finding is dropped only when one of the named checks below
proves it false; everything else stays (unsure). Checks are general: no target
file names, paths, line numbers, challenge names or rule+file pairs.
This script never reads the answer key, results, labels or progress files.

Checks (details and false-drop risk in docs/VERIFIER.md):
  V-VENDOR    bundled third-party library, detected by content
  V-CONST     input-class sink whose data is built only from literals / operator config
  V-CALLSITES input-class sink fed by a parameter that every call site passes as a literal
  V-GUARD     path sink directly inside an `if (!x.includes('/'))`-style guard on the same variable
  V-RAWTEXT   Pug finding inside a `script.` / `style.` raw-text block (it's JS/CSS, not template)
  V-READONLY  prototype-pollution traversal whose object is never written to

Run: python3 -I scripts/verify.py <target_repo> <semgrep.json> <label>
Writes results/raw_<label>_verified.json (Semgrep format) and results/evidence_<label>.jsonl
"""
import json, os, re, sys

# CWE classes where the danger is attacker-controlled data reaching a sink.
# Hard-coded secret (798), exposure (200, 548), brute force (307) etc. are NOT here:
# for those a literal value is the bug itself, so V-CONST/V-CALLSITES never apply.
INPUT_CWES = {20, 22, 23, 73, 74, 77, 78, 79, 89, 94, 95, 116, 134, 185, 601, 611, 943, 1333}
PATH_CWES = {22, 23, 73}
POLLUTION_CWES = {915, 1321}
MAX_DEPTH = 6
LOOKBACK = 80  # lines searched upward for a local definition

_src_cache = {}


def lines_of(repo, rel):
    p = os.path.join(repo, rel)
    if p not in _src_cache:
        try:
            _src_cache[p] = open(p, encoding="utf-8", errors="ignore").read().splitlines()
        except OSError:
            _src_cache[p] = []
    return _src_cache[p]


def cwes(meta):
    out = set()
    for c in meta.get("cwe") or []:
        m = re.match(r"CWE-(\d+)", str(c))
        if m:
            out.add(int(m.group(1)))
    if isinstance(meta.get("cwe"), str):
        m = re.match(r"CWE-(\d+)", meta["cwe"])
        if m:
            out.add(int(m.group(1)))
    return out


# ---------- tiny JS expression helpers (heuristic, conservative) ----------

STR_RE = r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\""
CONFIG_RE = r"\bconfig\.get\s*(?:<[^>]*>)?\s*\(\s*(?:" + STR_RE + r")\s*\)"
SAFE_CALLS = r"\bMath\.(?:floor|ceil|round|random|abs|min|max)\b|\.toString\s*\(\s*\)|\.toFixed\s*\(\s*\d*\s*\)"
KEYWORDS = {"new", "true", "false", "null", "undefined", "typeof", "as", "string", "number"}


def split_args(s):
    """Split a call's argument text on top-level commas (handles strings, regexes, nesting)."""
    args, depth, cur, i = [], 0, "", 0
    while i < len(s):
        ch = s[i]
        if ch in "'\"`":
            j = i + 1
            while j < len(s) and s[j] != ch:
                j += 2 if s[j] == "\\" else 1
            cur += s[i:j + 1]
            i = j + 1
            continue
        if ch == "/" and cur.strip() == "" and i + 1 < len(s) and s[i + 1] not in "/*":
            j = i + 1
            while j < len(s) and s[j] != "/":
                j += 2 if s[j] == "\\" else 1
            j += 1
            while j < len(s) and s[j].isalpha():
                j += 1
            cur += s[i:j]
            i = j
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
            i += 1
            continue
        cur += ch
        i += 1
    if cur.strip():
        args.append(cur.strip())
    return args


def is_literal(arg):
    a = arg.strip()
    return bool(re.fullmatch(STR_RE, a) or re.fullmatch(r"-?\d+(\.\d+)?", a)
                or re.fullmatch(r"/(?:\\.|[^/\\])+/[a-z]*", a)
                or re.fullmatch(CONFIG_RE, a)
                or (a.startswith("`") and a.endswith("`") and "${" not in a))


def find_definition(src, before_idx, name):
    """Last `const|let|var name = RHS` above the sink (single line). Returns (line_no, rhs) or None."""
    pat = re.compile(r"\b(?:const|let|var)\s+" + re.escape(name) + r"\s*(?::\s*[\w<>\[\]| ]+)?\s*=\s*(.+?);?\s*$")
    for i in range(before_idx - 1, max(-1, before_idx - LOOKBACK), -1):
        m = pat.search(src[i])
        if m:
            return i + 1, m.group(1)
    return None


def const_expr(expr, src, idx, depth, trail):
    """True only if every value in expr comes from literals, safe Math/toString calls,
    operator config, or locals that are themselves constant."""
    if depth > MAX_DEPTH:
        return False
    e = expr
    # template literals: check the interpolations only
    for inner in re.findall(r"\$\{([^}]*)\}", e):
        if not const_expr(inner, src, idx, depth + 1, trail):
            return False
    e = re.sub(r"`[^`]*`", " ", e)
    e = re.sub(CONFIG_RE, " ", e)
    e = re.sub(STR_RE, " ", e)
    e = re.sub(SAFE_CALLS, " ", e)
    e = re.sub(r"\b\d+(\.\d+)?\b", " ", e)
    for ident in re.findall(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", e):
        if ident in KEYWORDS:
            continue
        base = ident.split(".")[0]
        d = find_definition(src, idx, base)
        if not d:
            return False
        line_no, rhs = d
        rhs = rhs.strip()
        if rhs.startswith("[") and rhs.endswith("]"):
            items = split_args(rhs[1:-1])
            if not items or not all(is_literal(x) for x in items):
                return False
        elif not const_expr(rhs, src, line_no - 1, depth + 1, trail):
            return False
        trail.append({"line": line_no, "text": src[line_no - 1].strip()[:160]})
    return True


def sink_expression(text):
    """Data part of a flagged line: interpolations / call arguments after the first '('."""
    if "(" in text:
        return " ".join(split_args(text[text.index("(") + 1:]))
    if "=" in text:
        return text.split("=", 1)[1]
    return text


def enclosing_param_function(src, idx, param):
    """If `param` is a parameter of a named function/arrow above the sink, return (name, position, line_no)."""
    pats = [re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)"),
            re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]*)?=>")]
    for i in range(idx, max(-1, idx - LOOKBACK), -1):
        for p in pats:
            m = p.search(src[i])
            if m:
                params = [re.split(r"[:=?]", x)[0].strip() for x in m.group(2).split(",")]
                if param in params:
                    return m.group(1), params.index(param), i + 1
                return None  # nearest function doesn't take it as a parameter
    return None


def call_sites(repo, fname, defn_file, defn_line):
    pat = re.compile(r"(?<![\w$.])(?:[\w$]+\.)?" + re.escape(fname) + r"\s*\(")
    sites = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "test", "dist", "build")]
        for f in files:
            if not f.endswith((".ts", ".js", ".mjs", ".cjs")):
                continue
            p = os.path.join(root, f)
            rel = os.path.relpath(p, repo)
            for n, line in enumerate(lines_of(repo, rel), 1):
                if rel == defn_file and n == defn_line:
                    continue
                for m in pat.finditer(line):
                    if re.search(r"\bfunction\s*$|\b(?:const|let|var)\s+$", line[:m.start()]):
                        continue
                    sites.append((rel, n, split_args(line[m.end():])))
    return sites


# ---------- the checks ----------

def v_vendor(repo, f):
    src = lines_of(repo, f["file"])
    if len(src) < 10000:
        return None
    head = "\n".join(src[:20])
    banner = re.search(r"@license|@author|Copyright|\(c\)\s*\d{4}", head, re.I)
    local_imports = any(re.search(r"""(?:from\s+|require\()\s*['"]\.\.?/""", l) for l in src)
    if banner and not local_imports:
        return {"check_id": "V-VENDOR", "label": "false",
                "reason": f"bundled third-party library: {len(src)} lines, header banner, no local imports",
                "sink": {"file": f["file"], "line": 1, "text": src[0].strip()[:160]}}
    return None


def v_const(repo, f, cw):
    if not cw & INPUT_CWES:
        return None
    src = lines_of(repo, f["file"])
    idx = f["line"] - 1
    text = src[idx] if idx < len(src) else ""
    expr = sink_expression(text)
    trail = []
    if expr.strip() and const_expr(expr, src, idx, 0, trail):
        return {"check_id": "V-CONST", "label": "false",
                "reason": "all data reaching the sink is literal, Math-derived or operator config",
                "sink": {"file": f["file"], "line": f["line"], "text": text.strip()[:160]},
                "path": trail}
    return None


def v_callsites(repo, f, cw):
    if not cw & INPUT_CWES:
        return None
    src = lines_of(repo, f["file"])
    idx = f["line"] - 1
    text = src[idx] if idx < len(src) else ""
    expr = sink_expression(text)
    expr = re.sub(STR_RE, " ", expr)
    idents = {i.split(".")[0] for i in re.findall(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*", expr)} - KEYWORDS
    idents -= {"err", "console", "new", "RegExp", "eval"}
    if not idents:
        return None
    path = []
    for ident in sorted(idents):
        enc = enclosing_param_function(src, idx, ident)
        if not enc:
            return None
        name, pos, dline = enc
        sites = call_sites(repo, name, f["file"], dline)
        if not sites:
            return None
        for rel, n, args in sites:
            if pos >= len(args) or not is_literal(args[pos]):
                return None
            path.append({"file": rel, "line": n, "text": args[pos][:120]})
    return {"check_id": "V-CALLSITES", "label": "false",
            "reason": f"parameter(s) {sorted(idents)} receive literals at all {len(path)} call sites",
            "sink": {"file": f["file"], "line": f["line"], "text": text.strip()[:160]},
            "path": path}


def v_guard(repo, f, cw):
    if not cw & PATH_CWES:
        return None
    src = lines_of(repo, f["file"])
    idx = f["line"] - 1
    text = src[idx] if idx < len(src) else ""
    for i in range(idx - 1, max(-1, idx - 3), -1):
        m = re.search(r"if\s*\(\s*!\s*([\w$.]+)\.includes\(\s*['\"](/|\.\.)['\"]\s*\)\s*\)\s*\{?\s*$", src[i])
        if m and re.search(r"\b" + re.escape(m.group(1)) + r"\b", text):
            return {"check_id": "V-GUARD", "label": "false",
                    "reason": f"sink is directly inside a guard rejecting '{m.group(2)}' in {m.group(1)}",
                    "sanitizer": {"file": f["file"], "line": i + 1, "text": src[i].strip()[:160]},
                    "sink": {"file": f["file"], "line": f["line"], "text": text.strip()[:160]}}
        if src[i].strip() and not src[i].strip().startswith("//"):
            break
    return None


def v_rawtext(repo, f):
    if not f["file"].endswith(".pug"):
        return None
    src = lines_of(repo, f["file"])
    idx = f["line"] - 1
    if idx >= len(src):
        return None
    ind = len(src[idx]) - len(src[idx].lstrip())
    for i in range(idx - 1, -1, -1):
        s = src[i]
        if not s.strip():
            continue
        si = len(s) - len(s.lstrip())
        if si < ind:
            if re.match(r"\s*(script|style)\b[^\s]*\.\s*$", s):
                return {"check_id": "V-RAWTEXT", "label": "false",
                        "reason": "line is raw JS/CSS inside a Pug raw-text block, not template output",
                        "sanitizer": {"file": f["file"], "line": i + 1, "text": s.strip()},
                        "sink": {"file": f["file"], "line": f["line"], "text": src[idx].strip()[:160]}}
            ind = si
            if si == 0:
                break
    return None


def v_readonly(repo, f, cw):
    if not cw & POLLUTION_CWES:
        return None
    src = lines_of(repo, f["file"])
    idx = f["line"] - 1
    m = re.match(r"\s*([\w$]+)\s*=\s*\1\s*\[", src[idx]) if idx < len(src) else None
    if not m:
        return None
    var = m.group(1)
    # scan to end of enclosing function: stop at a line with lower indent than the loop start ends
    write = re.compile(r"\b" + re.escape(var) + r"\s*(\[[^\]]*\]|\.[\w$]+)\s*=(?!=)|Object\.assign\(\s*" + re.escape(var) + r"\b|merge\(\s*" + re.escape(var) + r"\b")
    for j in range(idx + 1, min(len(src), idx + 60)):
        if write.search(src[j]):
            return None
        if re.match(r"^\S", src[j]) or re.match(r"^\s{0,2}\}\s*$", src[j]):
            break
    return {"check_id": "V-READONLY", "label": "false",
            "reason": f"traversal only reads {var}[key]; no property write to {var} follows in the function",
            "sink": {"file": f["file"], "line": f["line"], "text": src[idx].strip()[:160]}}


def verify_one(repo, f, meta):
    cw = cwes(meta)
    for check in (lambda: v_vendor(repo, f), lambda: v_rawtext(repo, f),
                  lambda: v_guard(repo, f, cw), lambda: v_readonly(repo, f, cw),
                  lambda: v_const(repo, f, cw), lambda: v_callsites(repo, f, cw)):
        r = check()
        if r:
            return r
    return {"check_id": None, "label": "unsure", "reason": "no check proved it false; kept"}


def main():
    repo, run_path, label = sys.argv[1:4]
    raw = json.load(open(run_path))
    kept, ev = [], []
    for r in raw["results"]:
        meta = r.get("extra", {}).get("metadata", {}) or {}
        if meta.get("category") != "security":
            continue  # the scorer ignores these too
        p = r["path"]
        rel = os.path.relpath(p, repo) if os.path.isabs(p) else os.path.normpath(p)
        f = {"file": rel, "line": r["start"]["line"], "rule": r["check_id"].split(".")[-1]}
        v = verify_one(repo, f, meta)
        ev.append({**f, **v})
        if v["label"] != "false":
            kept.append(r)
    os.makedirs("results", exist_ok=True)
    json.dump({**raw, "results": kept}, open(f"results/raw_{label}_verified.json", "w"))
    with open(f"results/evidence_{label}.jsonl", "w") as out:
        for e in ev:
            out.write(json.dumps(e) + "\n")
    dropped = [e for e in ev if e["label"] == "false"]
    by = {}
    for e in dropped:
        by[e["check_id"]] = by.get(e["check_id"], 0) + 1
    print(f"verified {len(ev)} findings: kept {len(kept)}, dropped {len(dropped)} {by}")


if __name__ == "__main__":
    main()
