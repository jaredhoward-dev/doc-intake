# Contributing

- Open an issue first for anything larger than a small fix.
- Fixtures are synthetic. A pull request with a real document, path, name or value is closed.
- `doc_intake/` stays stdlib-only and host-agnostic (see `CLAUDE.md`).
- Tests: `python3 -I -m pytest -q tests`, and a test that fails without your
  change.
- Detector changes: `tests/test_detect_fuzz.py` plants fake values in seeded random text (300 cases by
  default). For a longer run: `DOC_INTAKE_FUZZ_CASES=5000 python3 -I -m pytest -q tests/test_detect_fuzz.py`
  (about 7 seconds). A failure names the case index and its text, so `_case(index)` rebuilds it.
- A version bump changes both `pyproject.toml` and `doc_intake.__version__`; `tests/test_packaging.py`
  checks they match.
- Pull request titles follow Conventional Commits (`feat:`, `fix:`, `docs:`, ...).
