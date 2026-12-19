# Guide for coding agents

This repository holds defensive companion code for the book *ARTEX Design
Patterns for Agentic Offensive Frameworks (AOF)*. Point an agent here plus
at the book master index and it can implement, extend, or audit the
defensive side chapter by chapter.

- Book master index: https://docs.google.com/document/d/1b_r_XTyXye988UQgpBaPJzgbOzXB0J35w5bjWPY4WNw/edit
- Layout: one folder per chapter, `chNN-<slug>/`, containing the module,
  `test_*.py`, and a README (pattern, defensive code, how to run, limits).
  Shared primitives: `artex_defense/` (audit, scope, evidence, policy).
- Run all tests: `python3 -m unittest discover` (568 tests, stdlib only,
  no network, deterministic; inject clocks/resolvers, never call real DNS).
- Claim language: never describe this code as ready for everyday
  or live-environment use. State what each example does, its
  limits, and the disclaimer (`artex_defense/disclaimer.py`); scenario
  words inside a defence (e.g. a "production-looking host" the replay
  guard refuses) are fine, claims about this code are not.
- Conventions: Python standard library only; defensive code only
  (detection, mitigation, verification — never exploit code); fail closed
  on unknown input; every module docstring states Chapter, Pattern, Threat,
  Defence, Limits; honest limits in every README; new code ships with
  unittest tests that pass before commit.
- When extending a chapter: read the chapter README first, keep the public
  API stable, add tests for the failure mode you fix, and update the
  chapter README and the root README chapter map in the same change.

- Local UI: `python3 -m artex_defense.ui` serves one testable page per
  chapter at http://127.0.0.1:8765/ (stdlib http.server, localhost only,
  no network, form input is data never code, sizes capped). Demo
  definitions live in `artex_defense/ui/demos_ch*.py`; each demo must call
  the real chapter code, ship a prefilled example, three verified
  experiments, and expected results — the same text feeds the chapter
  README. The disclaimer in `artex_defense/disclaimer.py` appears in the
  root README, every chapter README, and the UI footer; keep all three in
  sync by editing that one module.
