# v2 verifier: how it decides

`scripts/verify.py` reads Semgrep's output and labels each security finding:
- **false**: a named check proved it, so the finding is dropped. The evidence is written to `results/evidence_<label>.jsonl`.
- **unsure**: nothing proved it false, so it's kept. This is the default.

The verifier never labels **true** by itself. That needs a person, or the audit file.

It never reads `truth/`, `results/*_v*.json`, `labels/` or `progress/` (a test enforces this). It holds no target-specific names, paths or line numbers, and it makes no network or LLM calls.

## Checks
| Check | Drops a finding when… | Why it's general | False-drop risk |
|---|---|---|---|
| **V-VENDOR** | the file has ≥ 10,000 lines, a licence/author/copyright banner in its first 20 lines, and no relative imports | bundled libraries look like this in any repo; detected by content, never by path | a huge first-party file with a copyright header and no imports. Vendored code can still be vulnerable: track it with a dependency scanner instead |
| **V-CONST** | the rule is an input-class CWE (XSS, injection, eval, path, redirect, ReDoS, format string…) and every value on the flagged line resolves, within 80 lines above, to literals, `Math.*`, `.toString()` or `config.get('…')` | "the attacker can't reach this data" is the definition of a false positive for these classes | single-line definitions only; operator config is treated as trusted |
| **V-CALLSITES** | the flagged values are parameters of the nearest enclosing function, and every call site in the repo passes a literal in that position | one-hop interprocedural check; no call sites → kept | a call site the regex misses (dynamic calls, re-exports) |
| **V-GUARD** | path-class rule, and the sink sits directly inside `if (!x.includes('/'))` (or `'..'`) on the same variable | a direct guard blocks traversal to a file | only a guard in the same block counts; a guard in a caller doesn't |
| **V-RAWTEXT** | Pug finding on a line inside a `script.` / `style.` raw-text block | Pug passes those lines through as raw JS/CSS, so `!=` there is a comparison | none known |
| **V-READONLY** | prototype-pollution traversal `v = v[k]` with no property write, `Object.assign` or `merge` on `v` before the function ends | pollution needs a write | a write through an alias of `v` |

Hard-coded-secret, exposure and brute-force rules (CWE-798, 200, 548, 307) are never dropped by V-CONST or V-CALLSITES. For those, a literal value *is* the bug.

## v2 result on Juice Shop `c9f9922`
- **Strict metric (author key):**
  - 78 → **51 findings**, recall **48.3% → 48.3%**, precision floor **19.2% → 29.4%**, 17/27 challenges. Ratchet **PASS**.
  - Target was 30%. Not reached honestly; the next drop would have needed a target-specific tweak (brief §6).
- **Audit (hand-reasoned labels in `labels/juice-shop_v2_audit.csv`, written by Claude, never read by the verifier):**
  - **0 wrong drops** out of 27.
  - Agreement on drop / keep: 70/78 = 89.7%.
  - The verifier kept 8 findings the audit calls false. They need multi-hop data flow or knowledge of the API (Sequelize vs Mongo, intentional `.well-known` listing).
  - **21 real bugs are not on the key's tagged lines.** By the audit, about **71% (36/51)** of what v2 keeps is true.
  - The audit has one reviewer. The owner spot-check (`labels/spotcheck_v2.md`) is the second.
- **Lesson:** a precision floor scored against an author key under-counts. Most "noise" in a deliberately vulnerable app is real bugs that aren't tagged. Report both numbers.

## Known limits
- Heuristic parsing, not an AST. Multi-line definitions → `unsure`.
- No cross-file taint (CodeQL is a v3+ candidate).
- **The checks were designed while looking at Juice Shop's noise.** v3 (a hidden app, no retuning) is the real test.
