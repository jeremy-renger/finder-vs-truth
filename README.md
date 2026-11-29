# finder-vs-truth

**A bug finder that is scored against a locked answer key.**
Every version runs on deliberately vulnerable apps whose authors have published where the bugs are. Each run reports how many known bugs it found and how much of its output was noise. A change only gets merged if the score goes up.

> Finding is getting cheap; checking is the skill. This repo measures both.

## Scoreboard
| Version | Target | What changed | Recall (known bug lines hit) | Precision floor* | Challenges found |
|---|---|---|---|---|---|
| v0 | OWASP Juice Shop `c9f9922` | Semgrep CE 1.187 + public JS/TS rules, security category only | 20.7% (6/29) | 13.1% | 7 / 27 |
| **v1** | same | + 6 general rules (`rules/v1`) | **48.3% (14/29)** | **19.2%** | **17 / 27** |
| **v2** | same | + verifier (`scripts/verify.py`): 6 general checks drop only proven false positives, with evidence | **48.3% (14/29)** | **29.4%** (target 30%, missed honestly; audit: ~71% of kept findings are real) | **17 / 27** |
| v3 | hidden app (not scanned before v3) | v1+v2 unchanged: does it generalize? | to be reported, drop included | | |

\*Precision floor = findings that land within ±2 lines of a known bug. The authors tag only their challenge lines, so some "noise" may be real bugs. The true precision is at least this number.

## What v2 showed
- The verifier dropped 27 of 78 findings and **lost no known bug**. A hand audit found **0 wrong drops**.
- The strict metric undercounts. The audit found **21 real bugs that the author key doesn't tag**, because the key marks only coding-challenge lines. Details: `docs/VERIFIER.md`.

## What v1 still misses, and why
- Admin and score-board routes, token sale, web3 sandbox: hidden pages and business logic. No code pattern says "this should require login".
- Passkey overwrite and signature bugs, registering as admin, editing products: authorization logic that spans several files.
- Weak password hashing: the weak hash function is defined in another file. That needs cross-file (taint) analysis, which is a v3+ candidate.
- Crypto-address redirect list: data, not code.

A pattern scanner can't see "who is allowed to do this". That gap is where human review matters.

## How it works
1. `scripts/build_truth.py` freezes the answer key once, from the target's own `vuln-code-snippet vuln-line` tags. Its exclusions are documented in the file.
2. `truth/LOCK.sha256` pins the key. `scripts/score.py` refuses to score if the key changed.
3. `scripts/ratchet.py` fails if recall or precision drops, or if nothing improves.
4. CI (`.github/workflows/score.yml`) pins the Semgrep version, the rules commit and the target commit, then re-scores on every push.

## The v1 rules (general, not target-specific)
| Rule | Bug class |
|---|---|
| `angular-bypass-security-trust` | XSS: Angular sanitizer turned off |
| `url-allowlist-substring-check` | open redirect / SSRF: allowlist checked by substring |
| `mongo-filter-from-request` | NoSQL injection: request body used as a filter |
| `express-metrics-endpoint-no-auth` | information exposure |
| `rate-limit-key-from-forwarded-header` | brute force: client-controlled rate-limit key |
| `llm-tool-limit-only-in-description` | **AI agent bug: the limit is only in the prompt, not in the code** |

## Safety
See `docs/LAB_SECURITY.md`. This repo holds only practice-app results and issues that have been fixed and disclosed.

## Progress
`progress/skill_tree.csv` is the skill ladder with proof per skill. `progress/lab_log.csv` records every run, including the failed ones.

## How this was built
Maintainer: **Jeremy Renger**. This lab is AI-assisted, and its history says so: v0–v2 were implemented by Claude (Anthropic) to my plan and rules, which are a locked answer key, a ratchet, pinned versions and practice targets only. I set the problem, the rules and the acceptance gates, and I decide what merges. From v2 on, a merge waits for my hand spot-check of sampled findings. `progress/lab_log.csv` records who did what on each run.
