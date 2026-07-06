# PHASE 0 — Scaffold (paste this whole file to Claude Code)
Read CLAUDE.md fully, then NEXUS-BUILD.md fully. Then:
1. `git init` (if no repo). Create the full directory tree from NEXUS-BUILD.md §3 (empty `__init__.py` files, package layout exact), plus `evolve/` per docs/EVOLVE.md §9 and `eval/`, `phases/` untouched.
2. Write `config.py` and `.env.example` exactly per docs/CONFIG.md. Write `requirements.txt` per docs/REQUIREMENTS.md, then create venv, install, run the import check, and `pip freeze > requirements.lock.txt`.
3. Write `db/session.py` + empty `db/models.py`, `main.py` app factory that boots with zero routers, `tests/conftest.py` skeleton fixtures (docs/TESTING.md §2), and `PROGRESS.md` from PROGRESS-TEMPLATE.md.
4. SELF-REVIEW LOOP (CLAUDE.md §8): checklist-diff vs this phase spec → run gates → fix → record.
GATES: `pytest -q` green (may be 0 tests but must run) · `python -c "import main"` · `python -m compileall .` · commit `P0: scaffold`.
Report per CLAUDE.md §7. STOP after this phase.
