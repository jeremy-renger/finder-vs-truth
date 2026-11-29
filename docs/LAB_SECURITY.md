# Securing the lab

The lab runs deliberately broken apps and reads untrusted code, so it needs its own safety rules.

## 1. Containment
- Run vulnerable apps (Juice Shop and others) **only in Docker or the Kali VM**, bound to `127.0.0.1`. Never use `0.0.0.0`, never forward router ports, never let it run unattended.
- Stop and remove containers after each session: `docker compose down`.
- Use a separate browser profile for testing. Don't sign in to personal accounts in it.

## 2. Untrusted code
- **Scan, don't run.** Static analysis (Semgrep) reads code. `npm install`, `pip install`, `make` or test scripts in a cloned repo **run** its code. Never run them outside the VM.
- Clone targets into `targets/` and keep that folder out of git (see `.gitignore`).
- **Don't point AI agents with shell access at untrusted repos.** READMEs and code comments can carry prompt injection that tells the agent to run commands or leak files. Give an agent a read-only copy, with no network and no secrets in reach. This lab teaches that very bug.

## 3. Secrets
- The lab needs no secrets. Never store tokens, API keys or `.env` files here.
- Store platform logins (HackerOne, Bugcrowd, PortSwigger, Gray Swan) in a password manager, with 2FA on each.
- Keep the lab separate from every other project's machine folders and cloud tokens.

## 4. Findings handling (embargo)
- **Two repos:**
  - Public `finder-vs-truth` holds practice-app results and fixed or disclosed issues only.
  - Private `security-notes` holds everything unreported.
- An unreported real-world finding never goes in a public commit, issue, post, screenshot or AI chat that's shared.
- Report through the project's `SECURITY.md` or GitHub private vulnerability reporting. Publish only after a fix plus the maintainer's OK, or the program's disclosure rules.

## 5. Supply chain of the lab itself
- Pin versions in CI: Semgrep version, rules-repo commit, target commit.
- The answer key is locked by sha256 (`truth/LOCK.sha256`). The scorer refuses to run if it changes, and changing it needs a written reason in `progress/lab_log.csv`.
- Review every Codex branch before merging. CI runs the ratchet on each one.

## 6. Scope discipline
- Scan only labeled practice apps, code you own, and open-source code cloned locally.
- Live targets only within a program's written scope and rate limits, by hand, by the owner.
- Never run the finder against a live site.
