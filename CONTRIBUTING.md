# Contributing to QuackS7

Thanks for your interest. This document explains how to contribute to
QuackS7, how contributions flow between QuackS7 and upstream awlsim, and
the code style and testing expectations.

## The upstream-vs-fork boundary

QuackS7 is a friendly fork of [mbuesch/awlsim](https://github.com/mbuesch/awlsim).
Some of our work is generally useful to all awlsim users and belongs
upstream; some is QuackS7-specific and stays in this fork. Knowing which
is which is the first thing every contributor needs to understand.

### Goes UPSTREAM (PR to mbuesch/awlsim)

- **New SFCs and SFBs** in `awlsim/core/systemblocks/`
- **New IEC library functions** in `awlsim/library/iec/`
- **Bug fixes anywhere in `awlsim/`**
- **Test additions** in `tests/` for the above
- **The diagnostic buffer** in `awlsim/core/diag_buffer.py` — it's useful
  in awlsim even without the rest of QuackS7
- Cython patching fixes, build system fixes, documentation fixes

Workflow for upstream-bound changes:

1. Make the change on a feature branch in the QuackS7 fork
2. Open a PR against `mbuesch/awlsim` master
3. Engage with review, iterate
4. Once merged upstream, rebase the QuackS7 fork on the new upstream master
5. If the PR sits without response for >4 weeks, cherry-pick into
   `quacks7-local` branch and document that it's awaiting upstream review

### Stays in QuackS7 FORK only

- **Everything in `quacks7/`** — the top-level `quacks7/` directory is
  the self-contained QuackS7 module. It never goes upstream because it
  represents a different scope (SoftPLC vs. simulator).
- **Interrupt controller changes to `awlsim/core/cpu.py`, `callstack.py`,
  `lstack.py`** — unless Michael Büsch explicitly wants them upstream
- **S7comm server** — lives entirely in `quacks7/s7comm/`
- **Configuration loader** — lives entirely in `quacks7/config/`
- **QuackS7-specific README, docs, CI workflows**

Workflow for fork-only changes:

1. Make the change on a feature branch
2. Open a PR against `quacks7/awlsim` master
3. Code review by at least one other contributor
4. Merge when green in CI and approved

## Code style

QuackS7 follows awlsim's existing style for code inside `awlsim/` and PEP 8
for new code inside `quacks7/`. Specifically:

- **Inside `awlsim/`:** match the surrounding file. awlsim uses a specific
  style for Cython compatibility (`#+cdef`, `#@cy`, etc. — see
  `DEVELOPMENT.md` for the annotations). When in doubt, look at similar
  files.
- **Inside `quacks7/`:** PEP 8, `black`-compatible formatting (line length
  100), type annotations wherever reasonable. No Cython annotations needed
  since `quacks7/` is pure Python.
- **Imports:** stdlib, then third-party, then local — each group separated
  by a blank line.
- **Docstrings:** Google style or reStructuredText. Match file.
- **Comments:** English. Present tense.
- **File encoding:** UTF-8.

## Running tests

### Full test suite (pre-PR requirement)

```bash
# Pure Python
AWLSIM_CYTHON=0 ./tests/run.sh

# Cython build + tests
./maintenance/build.sh
AWLSIM_CYTHON=2 ./tests/run.sh
```

Both must pass before opening a PR. CI will run them regardless.

### QuackS7 unit tests

```bash
pytest quacks7/
```

These are the unit tests for new QuackS7 modules. Fast, pure Python only.

### Integration tests

```bash
pytest quacks7/tests/integration/
```

These spin up a QuackS7 instance and exercise it with real S7 client
libraries (Snap7). Slower; may require network access.

## Commit messages

- First line: 50 chars or less, imperative mood
  ("Add SFC 4 READ_RTM", not "Added SFC 4 READ_RTM")
- Blank line
- Body: wrap at 72 chars, explain _why_ not _what_
- Reference issues with `Refs #N` or `Closes #N`

Example:

```
Add SFC 4 READ_RTM implementation

Implements the Read Run-time Meter standard function following
the pattern of SFC 47. Introduces a shared runtime_meters helper
module that will also back SFC 2 SET_RTM and SFC 3 CTRL_RTM in
follow-up PRs.

Refs #123
```

## Pull request process

1. Fork or branch
2. Implement the change with tests
3. Run the full suite locally, both pure-Python and Cython
4. Open PR against `master`
5. CI must be green before review
6. At least one reviewer approval before merge
7. Squash-merge by default (exceptions for multi-commit refactors with
   clear independent commits)

## Testing new SFCs

Every new SFC needs a test in `tests/tc500_systemblocks/sfc/`. The
convention is:

- `sfcNN.awl` — the AWL test program
- `sfcNN.awl.conf` — test metadata and expected outputs

Look at existing tests in the same directory as templates. `sfc21.awl` and
`sfc47.awl` are the cleanest starting points.

## Testing new QuackS7 modules

Unit tests live in `quacks7/<module>/tests/test_*.py`. Use pytest and
pydantic for fixtures where appropriate. Keep unit tests fast (< 1 second
each) and isolated — no network, no real hardware, no awlsim core unless
the test specifically needs it.

Integration tests live in `quacks7/tests/integration/test_*.py` and may
spin up a real QuackS7 instance.

## Reviewing PRs

When reviewing, check:

1. **Correctness** — does it do what it claims? Is it faithful to the
   Siemens reference for new SFCs?
2. **Tests** — is the new behavior covered? Are edge cases exercised?
3. **Style** — does it match the surrounding code?
4. **Upstream boundary** — is this going to the right place? New SFCs
   should be upstream-bound; QuackS7-specific logic should stay in fork.
5. **Cython compatibility** — if touching `awlsim/core/`, does the Cython
   build still work? CI will catch this but review should flag it early.
6. **Documentation** — are new public APIs documented? Did the design docs
   need updating?

## Getting help

- Open an issue for bugs or feature requests
- Use GitHub discussions for design questions
- For questions about awlsim internals, read `DEVELOPMENT.md` and the
  existing code first, then ask

## License

All contributions are accepted under GPLv2+. By submitting a PR, you
confirm that you have the right to contribute the code and that you agree
to license it under GPLv2+.

## Code of conduct

Be kind. Be patient. Technical disagreements are fine; personal attacks
are not. We're building infrastructure together.
