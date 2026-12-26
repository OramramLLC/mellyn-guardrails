# AGENTS.md — Mellyn Guardrails (Planes 1–2)

> Lean Antigravity project index (<35 lines). Full OWASP rules live in `.agent/rules/owasp-secure-ai-coding.md`.

### Architecture
- `.agent/rules/` : Canonical OWASP AI secure-coding ruleset (Antigravity loads directly; synced to `.cursorrules` and `.github/copilot-instructions.md`)
- `.agents/`      : Deterministic Antigravity hooks (`hooks.json`) and optional modular skills (`skills/*/SKILL.md`)
- `.semgrep/`     : Custom OWASP AI Semgrep rules & fixtures (test from inside `.semgrep/`)
- `scripts/`      : Rule-sync & hidden-Unicode checker, supply-chain verifier, CI runner, and Antigravity hook guard
- `_hook_backend/`: Zero-dependency PEP 517 backend for offline `pre-commit` installation

### Verification Commands
- On Windows, use `py` if `python` opens the Microsoft Store.
- `python -m unittest discover -s tests -v` : Full guardrail regression suite
- `python scripts/sync_agent_rules.py --check` : Sync + hidden-Unicode scan (rules, skills, hooks)
- `python scripts/verify_dependencies.py --online` : Anti-slopsquatting & lockfile check
- `ruff check . && ruff format --check .` : Lint & format check (includes Bandit `S` rules)
- `cd .semgrep && semgrep --test .` : Verify Semgrep rule fixtures

### Model & Tool Routing
- Rule/CI security architecture : `gemini-4-neon` (`High`)
- Everyday script/test updates  : `Orchestrator` (`gemini-4-neon` + `gemini-helium`) or `gemini-4-neon` (`Medium`)

### Non-Negotiable Rules
1. Never weaken baseline CI gates, scanner configs, or self-policy protections to make a check pass.
2. Edit only `.agent/rules/owasp-secure-ai-coding.md`, then regenerate copies with `python scripts/sync_agent_rules.py`.
3. Never commit secrets, skip hooks (`--no-verify`), or force-push (`--force`).
