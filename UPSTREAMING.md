# UPSTREAMING.md

How this fork relates to `mbuesch/awlsim` and what work is staged for
offer-back. Authored 2026-04-25 by the downstream fork team per the
fork's upstream-back intent recorded in its rulings register, and on
the back of a fork-side awlsim-health audit of the same date.

## 1. Fork relationship

This repository is a fork of [`mbuesch/awlsim`](https://github.com/mbuesch/awlsim)
(GPLv2+), the long-running open-source S7 STL/AWL simulator. The fork
adds a downstream SoftPLC layer — an S7-300/400-compatible overlay
(S7comm server, MC7 disassembler, interrupt OB dispatcher, Siemens-
compatibility adapters) — on top of the awlsim execution core.

Three git remotes are configured:

| Remote     | URL                                          | Purpose |
|------------|----------------------------------------------|---------|
| `origin`   | `<downstream-fork>/awlsim.git`               | Primary fork working remote (main dev target). |
| `fork`     | `<downstream-fork>/awlsim-fork.git`          | Secondary publish remote (mirror; historical). |
| `upstream` | `https://github.com/mbuesch/awlsim.git`      | Read-only reference to upstream master for rebasing + PR staging. |

The fork is currently **67 commits ahead of `upstream/master`** (as of
2026-04-25). Most of that delta is downstream-specific and will stay in
the fork; a smaller subset is staged on `upstream-pr/*` branches for
offer-back (§2 below).

## 2. Upstreamable scope — what could be offered back

Work intended for upstream consumption lives on branches prefixed
`upstream-pr/`. Each branch is rooted at a known point on
`upstream/master` and contains only commits that:

- Have zero downstream-specific dependencies (no references to the
  downstream overlay package directory, no citations of downstream
  ADR / contract identifier schemes).
- Build and test against awlsim's pure-Python path alone.
- Touch awlsim-core subsystems that the upstream maintainer would
  recognize as in-scope (parser, CPU core, standard SFC library,
  operand translation).

Current `upstream-pr/*` branches staged for offer-back:

| Branch                                     | Commits | Scope |
|--------------------------------------------|---------|-------|
| `upstream-pr/sfc4-read-rtm`                | 1       | SFC 4 READ_RTM — runtime meter read. |
| `upstream-pr/sfc1-read-clk`                | 2       | SFC 1 READ_CLK — system clock read (+ SFC 4). |
| `upstream-pr/sfc0-set-clk`                 | 3       | SFC 0 SET_CLK — system clock write (+ SFC 1 + SFC 4). Logical PR stack. |
| `upstream-pr/optrans-pe-pa-bit`            | 19      | Parser: bit-width PE/PA operand descriptors. **Currently carries unrelated downstream-integration commits — needs rebase-clean before offer.** |
| `upstream-pr/cpu-periphery-bit-read`       | 19      | CPU: bit-width peripheral input read. **Same rebase-clean issue as above.** |
| `upstream-pr/bit-width-periphery-combined` | 2       | Clean rebase of the two preceding branches combined — parser + CPU bit-width periphery. This is the offer-ready form. |

The `sfc0-set-clk` + `sfc1-read-clk` + `sfc4-read-rtm` trio forms a
natural PR stack (each builds on the previous). Offer them as three
sequential PRs or one combined "standard clock/RTM SFCs" PR,
maintainer's preference.

The `bit-width-periphery-combined` branch is the offer-ready form of
the parser + CPU bit-width periphery work; the two longer branches
(`optrans-pe-pa-bit`, `cpu-periphery-bit-read`) are working branches
that accreted unrelated downstream-integration commits and should not
be offered as-is.

## 3. Non-upstreamable scope — downstream-specific

The following stays in the fork and is NOT offered upstream:

- The entire downstream overlay package directory — S7comm server,
  MC7 disassembler, hardware-config YAML loader, diagnostic buffer,
  interrupt OB dispatcher, Siemens-compatibility adapters. Out of
  awlsim's scope; upstream is a simulator, not a SoftPLC.
- The downstream soak-test documentation and harness.
- Any commit whose message cites downstream ADR / contract identifier
  schemes, downstream open-question identifiers, or other fork-internal
  identifiers.
- The downstream-flavoured README at the fork root (`README.md`); the
  original awlsim README is preserved as `README-awlsim.md` and is
  what upstream sees.
- Downstream phase-tracking branches and the associated work.

## 4. PR hygiene conventions

Rules for anyone preparing a would-be-upstream commit:

- **Branch off `upstream/master`, not off the fork's working branch.**
  Every `upstream-pr/<topic>` branch starts from a known upstream SHA
  so that a `git log upstream/master..upstream-pr/<topic>` shows only
  the work being offered.
- **Commit messages drop downstream identifiers.** No references to
  downstream ADR / contract identifier schemes, no downstream
  open-question identifiers. Those IDs are meaningless to mbuesch.
  Use plain descriptive subjects matching upstream's existing style
  (upstream uses terse imperative-mood subjects, no Conventional
  Commits prefix — match that, not the fork's internal commit-message
  style).
- **Self-contained builds.** Each `upstream-pr/*` branch must `./setup.py
  build` and pass `./tests/run.sh` against the pure-Python path alone,
  without any file from the downstream overlay. Verify by checking out
  the branch in a clean worktree and running the upstream test suite.
- **Pure-Python parity required.** Upstream does not accept Cython-only
  changes. If a patch is Cython-accelerated, the pure-Python path must
  still be correct and pass tests.
- **One topic per branch.** Don't carry unrelated drive-bys. The two
  `upstream-pr/*` branches flagged above (`optrans-pe-pa-bit`,
  `cpu-periphery-bit-read`) got contaminated with downstream-integration
  merge commits and should not be offered in their current form —
  rebase onto upstream/master first, cherry-picking only the topic
  commits.

### 4a. Mbuesch-derived PR gates (binding 2026-04-25, revised from primary sources)

Upstream maintainer reviewed the first batch of fork-originated PRs
(mbuesch/awlsim #35 SFC 4, #36 SFC 1, #37 SFC 0, 2026-04-17) and
returned specific per-line comments plus framing guidance via email.
Full record is held in downstream's PR-review-comments register
(verbatim + thematic summary + pre-PR checklist) alongside the
downstream's record of the maintainer's correspondence.

Büsch's 2026-04-24 summary verbatim: "Mainly I am interested in
**self contained** PRs that add useful features and that are
**human review-able**." The word is **"review-able"**, not "readable"
— it's about scoping so a human reviewer can effectively review,
not primarily about prose style. Readability is a necessary condition
within scope; scope is the headline.

Every upstream-bound commit must satisfy all six themes. A downstream
code-reviewer enforces these at the downstream pre-push gate, ahead of
`git push` to the fork remote that feeds the upstream PR.

**Theme 1 — Code organization (generic helpers belong in common modules).**
PR #36/#37 comments: "This is a generic (not SFC/SFB related) helper
function. It shall reside in a data type conversion related common
module." BCD↔integer converters and similar data-type helpers live
in `datatypehelpers.py`-shaped modules, not inside
`awlsim/core/systemblocks/`. Pre-PR check: grep the patch for new
functions in systemblock files; relocate any that are not
SFC/SFB-specific; check whether an existing upstream helper already
covers the need.

**Theme 2 — Naming discipline.**
PR #36 comment: "This should have `CLK` in its name to show that it
is related to READ_CLK/SET_CLK." Helper function names semantically
link to the SFC/SFB they support; generic-sounding names for
SFC-tied helpers obscure the call site's intent.

**Theme 3 — Doc-comment hygiene.**
PR #36 comment: "do not talk in doc comments about what future
changed might do. Avoid that in general, but if it's useful, just
use comments." Docstrings describe what the function does now, not
speculation about future changes. Forward-looking prose, if
genuinely useful, moves to `#` comments — not docstrings. Pre-PR
grep: `will be`, `future`, `eventually`, `planned` in docstrings.

**Theme 4 — State scoping (no module-level globals).**
PR #37 comment: "A global variable is not acceptable for this.
Store it per-CPU." Any state — including cached converted values —
lives on the per-CPU object (`S7CPU` or equivalent), never at
module scope. awlsim supports concurrent CPU instances; module-level
state corrupts isolation. Pre-PR grep: top-level `=` that isn't a
constant or function def.

**Theme 5 — Test discipline (read-back-verify, correctness over error-only).**
PR #37 comment on `sfc0.awl:58`: "The test cases are incomplete.
Read the clock back after a successful write and check if it was
actually changed correctly." Verbatim specification of what we
paraphrased as "valid-inputs-return-correct-outputs."
Every write-path or state-transition test reads back and asserts
the written/transitioned value. Error-path tests (invalid input
rejected with correct code) stay, but **in addition** to correctness
tests, not in place of them.

**Theme 6 — PR scoping (one topic per PR, strict).**
PR #37 comment verbatim: "SFC4 is unrelated and SFC1 is in another
PR already. If there are dependencies between changes, put them
into single PR, if there are no dependencies, do *not* put them
into single PRs. Use multiple independent PRs. Leave the merging
to upstream." One topic per branch, one topic per PR. Drive-by
fixes or "might as well" inclusions do not go in the same PR.
Pre-PR: `git log upstream/master..HEAD --oneline` shows only
the one topic's commits; if anything else appears, split.

**Theme 7 — Maintainer interest priority.**
Email 2026-04-16 verbatim: "I am definitely interested in parts.
Not sure about the whole thing, but I am interested in: Bug fixes.
Other functional improvements of existing features. Filling out
spaces where there are explicit TODO/FIXME in the current code.
Additional function blocks." First-offer slate prioritizes in
this order: bug-fixes first (highest maintainer interest), then
functional improvements, then TODO/FIXME completion, then function
blocks. S7comm and MC7 out of scope (Büsch: "I am not that much
interested in all the S7comm and MC7 stuff... It would be great to
have that in a downstream fork.") — those stay fork-local forever.

A commit that fails any theme bounces back to the fork's authoring
engineer for revision before upstream PR push.

## 5. Contact history + ongoing protocol

Upstream contact is **already established**, not a pending first-outreach.

- 2026-04-16 — fork team sent initial outreach email to `m@bues.ch`.
- 2026-04-16 — Büsch replied positively; stated interest areas (bug fixes > functional improvements > TODO/FIXME > function blocks); asked for fully-public fork; said S7comm/MC7 out of scope for upstream.
- 2026-04-17 — fork team submitted first batch: mbuesch/awlsim #35 (SFC 4), #36 (SFC 1), #37 (SFC 0). All three still `OPEN`.
- 2026-04-17 — Büsch returned per-line review comments (themes 1–6 in § 4a above). Email: "The code looks mostly, Ok. Please think about what actually makes most sense before sending random things or everything at once."
- 2026-04-22 — fork team paused pending downstream framework housekeeping.
- 2026-04-24 — Büsch: "Mainly I am interested in self contained PRs that add useful features and that are human review-able."
- 2026-04-25 — downstream framework housekeeping closed; PR quality gates in § 4a derived from primary-source review.

Ongoing protocol:

1. **Revise the three open PRs (#35, #36, #37) against § 4a gates before re-engaging.** Relocate BCD helpers to a common module; add CLK-named naming; strip forward-looking docstring prose; move state to per-CPU; add read-back-verify tests; split any mixed-topic content across independent PRs. Re-push and comment on each PR.
2. Queue the next upstream offer only after mbuesch resolves (merge/close/further-review) at least one of #35/#36/#37. The downstream three-pending-max cadence stays; don't push a fourth while three already sit.
3. Every future PR passes a downstream code-reviewer against § 4a gates before push; a downstream retrospective sweep feeds `UPSTREAM_BUGS.md` so the next slate has coherent priority ordering (bug-fixes first per theme 7).
4. Do not dump branches as simultaneous PRs. The downstream three-pending-max rule stands.

The fork is a good-faith citizen of the awlsim ecosystem. The downstream SoftPLC layer exists because awlsim exists.

## 6. Pending blockers before first upstream PR

What must be true before we open the first PR upstream:

Fork-readiness items (most addressed in 2026-04-25 scrub):

- [x] `UPSTREAMING.md` exists at fork root.
- [x] `.gitignore` covers the 8 Cython build-artifact trees + `.coverage`.
- [x] README's `./awlsim-server` / downstream-server inconsistency resolved.

Items blocking *re-engagement* with the three OPEN PRs (#35/#36/#37) and the next upstream offer:

- [ ] Revise PR #36 (SFC 1): relocate BCD helper to common module; rename with `CLK`; strip forward-looking docstring prose.
- [ ] Revise PR #37 (SFC 0): relocate helpers; move module-level state to per-CPU; add read-back-verify tests (`sfc0.awl`); split out any non-SFC-0 content.
- [ ] Revise PR #35 (SFC 4) if needed: no explicit review comments; re-read once #36/#37 revisions clarify Büsch's theme-1/5 expectations, then align.
- [ ] `upstream-pr/bit-width-periphery-combined` rechecked against a fresh `upstream/master` fetch — confirm still a clean 2-commit delta.
- [x] Rebase the two contaminated `upstream-pr/*` branches (`optrans-pe-pa-bit`, `cpu-periphery-bit-read`) against `upstream/master`, cherry-picking only topic commits. *(Done 2026-04-25 via Path B: new branch off `upstream/master` + cherry-pick of the single topic commit. Now `optrans-pe-pa-bit` at `cbdaab59` and `cpu-periphery-bit-read` at `1b909db8`, each one commit ahead of `upstream/master`. Prior contaminated SHAs `dbc8984a` / `2d3a68c9` removed from refs; reachable via reflog if archeology ever needed.)*
- [ ] Downstream retrospective sweep of scattered upstream-bug findings into a downstream `UPSTREAM_BUGS.md` register, so the post-SFC slate leads with bug-fixes (theme 7 priority).

Non-blockers (the fork-side health audit's top-3 debt hotspots — `cpu.py` 3065 LoC, `mc7/disasm.py` no-coverage, Cython parallel-build dead code) are downstream-side concerns and do not block upstream offer-back. Upstream-facing code paths are clean enough; debt lives in the fork's additions.

## 7. Change log

| Date       | Change |
|------------|--------|
| 2026-04-25 | Initial `UPSTREAMING.md` seeded per the fork team's upstream-back intent + the fork-side awlsim-health audit. Enumerated 6 `upstream-pr/*` branches, flagged 2 as needing rebase-clean, identified `bit-width-periphery-combined` and the SFC clock/RTM stack as offer-ready. |
| 2026-04-25 | Revised § 4a gates from primary-source themes after the email-correspondence record landed + `gh api` retrieval of mbuesch's verbatim PR review comments on #35/#36/#37. § 5 rewritten to reflect that contact is already established — three PRs OPEN and need revision before further offers; not a first-outreach scenario. § 6 retargeted at re-engagement blockers. |
| 2026-04-25 | Path B rebase executed on both contaminated branches per `§ 4a` theme 6 "one topic per branch". `upstream-pr/optrans-pe-pa-bit` now at `cbdaab59` (1 commit); `upstream-pr/cpu-periphery-bit-read` now at `1b909db8` (1 commit). Path B path (fresh branch from `upstream/master` + cherry-pick topic) preferred over in-place interactive rebase for heavily contaminated branches. Recovery note: initial attempt polluted a downstream phase-tracking branch with the topic commit due to dirty-worktree checkout failure; fully reversed via `git reset --hard` back to `0acb9ebd` plus stash/unstash of WIP — the phase branch restored to pre-Path-B state with WIP intact. Test run on the two clean branches is the user's call before any `git push` (Cython build + pure-python test suite). |
