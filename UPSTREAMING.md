# UPSTREAMING.md

How this fork relates to `mbuesch/awlsim` and what work is staged for
offer-back. Authored 2026-04-25 by `scooter` per customer upstream-back
intent (CUSTOMER_NOTES.md 2026-04-25 entry) + walter's awlsim-health audit
of the same date.

## 1. Fork relationship

This repository is a fork of [`mbuesch/awlsim`](https://github.com/mbuesch/awlsim)
(GPLv2+), the long-running open-source S7 STL/AWL simulator. The fork
adds QuackS7 — an S7-300/400-compatible SoftPLC layer (S7comm server,
MC7 disassembler, interrupt OB dispatcher, Siemens-compatibility adapters) —
on top of the awlsim execution core.

Three git remotes are configured:

| Remote     | URL                                                    | Purpose |
|------------|--------------------------------------------------------|---------|
| `origin`   | `https://github.com/occamsshavingkit/awlsim.git`       | Primary fork working remote (main dev target). |
| `fork`     | `https://github.com/occamsshavingkit/awlsim-fork.git`  | Secondary publish remote (mirror; historical). |
| `upstream` | `https://github.com/mbuesch/awlsim.git`                | Read-only reference to upstream master for rebasing + PR staging. |

The fork is currently **67 commits ahead of `upstream/master`** (as of
2026-04-25). Most of that delta is QuackS7-specific and will stay in
the fork; a smaller subset is staged on `upstream-pr/*` branches for
offer-back (§2 below).

## 2. Upstreamable scope — what could be offered back

Work intended for upstream consumption lives on branches prefixed
`upstream-pr/`. Each branch is rooted at a known point on
`upstream/master` and contains only commits that:

- Have zero QuackS7-specific dependencies (no references to `quacks7/`,
  no `CONTRACT-NNNN` / `ADR-NNNN` citations).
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
| `upstream-pr/optrans-pe-pa-bit`            | 19      | Parser: bit-width PE/PA operand descriptors. **Currently carries unrelated Phase-2 commits — needs rebase-clean before offer.** |
| `upstream-pr/cpu-periphery-bit-read`       | 19      | CPU: bit-width peripheral input read. **Same rebase-clean issue as above.** |
| `upstream-pr/bit-width-periphery-combined` | 2       | Clean rebase of the two preceding branches combined — parser + CPU bit-width periphery. This is the offer-ready form. |

The `sfc0-set-clk` + `sfc1-read-clk` + `sfc4-read-rtm` trio forms a
natural PR stack (each builds on the previous). Offer them as three
sequential PRs or one combined "standard clock/RTM SFCs" PR,
maintainer's preference.

The `bit-width-periphery-combined` branch is the offer-ready form of
the parser + CPU bit-width periphery work; the two longer branches
(`optrans-pe-pa-bit`, `cpu-periphery-bit-read`) are working branches
that accreted unrelated Phase-2 commits and should not be offered
as-is.

## 3. Non-upstreamable scope — QuackS7-specific

The following stays in the fork and is NOT offered upstream:

- The entire `quacks7/` subtree — S7comm server, MC7 disassembler,
  hardware-config YAML loader, diagnostic buffer, interrupt OB
  dispatcher, Siemens-compatibility adapters. Out of awlsim's scope;
  upstream is a simulator, not a SoftPLC.
- `SOAK_TEST.md` and the `quacks7/tests/soak/` harness.
- Any commit whose message cites `CONTRACT-NNNN`, `ADR-NNNN`, `F-NNN`,
  `Q-NNNN`, or other QuackS7-internal identifiers.
- The QuackS7-flavoured README at the fork root (`README.md`); the
  original awlsim README is preserved as `README-awlsim.md` and is
  what upstream sees.
- Phase-N branch prefixes (`phase5/track-a-mc7-continuation`, etc.)
  and the associated work.

## 4. PR hygiene conventions

Rules for anyone preparing a would-be-upstream commit:

- **Branch off `upstream/master`, not off the fork's working branch.**
  Every `upstream-pr/<topic>` branch starts from a known upstream SHA
  so that a `git log upstream/master..upstream-pr/<topic>` shows only
  the work being offered.
- **Commit messages drop QuackS7 identifiers.** No `Refs: CONTRACT-NNNN`,
  no `ADR-NNNN`, no `F-NNN`. Those IDs are meaningless to mbuesch. Use
  plain descriptive subjects matching upstream's existing style
  (upstream uses terse imperative-mood subjects, no Conventional Commits
  prefix — match that, not QuackS7's Q-0009 style).
- **Self-contained builds.** Each `upstream-pr/*` branch must `./setup.py
  build` and pass `./tests/run.sh` against the pure-Python path alone,
  without any file from the `quacks7/` subtree. Verify by checking out
  the branch in a clean worktree and running the upstream test suite.
- **Pure-Python parity required.** Upstream does not accept Cython-only
  changes. If a patch is Cython-accelerated, the pure-Python path must
  still be correct and pass tests.
- **One topic per branch.** Don't carry unrelated drive-bys. The two
  `upstream-pr/*` branches flagged above (`optrans-pe-pa-bit`,
  `cpu-periphery-bit-read`) got contaminated with Phase-2 merge commits
  and should not be offered in their current form — rebase onto
  upstream/master first, cherry-picking only the topic commits.

## 5. Contact protocol

First outreach to `mbuesch` (Michael Büsch, upstream maintainer):

1. Open a GitHub issue on `mbuesch/awlsim` describing this fork,
   explaining what QuackS7 is, and listing the `upstream-pr/*` branches
   that are staged. Ask for his review preferences (one PR at a time?
   stacked PRs OK? preferred style for new SFCs?).
2. Offer **one** PR as the courtesy first-contact. The `bit-width-
   periphery-combined` branch is a good candidate — small (2 commits),
   self-contained, clearly in-scope, easy to review. The SFC clock/RTM
   stack is the other reasonable first-offer.
3. Do NOT dump all six branches as simultaneous PRs. That's a poor
   first impression and makes review harder.
4. If mbuesch engages positively, queue the rest of the SFC stack and
   the parser+CPU bit-width work based on his review cadence.
5. If mbuesch declines or doesn't respond within a reasonable window
   (2–4 weeks), the fork continues carrying the patches; they remain
   offered. No hostility, no public fork-vs-upstream posturing — just
   carry on.

The fork is a good-faith citizen of the awlsim ecosystem. QuackS7 exists
because awlsim exists.

## 6. Pending blockers before first upstream PR

What must be true before we open the first PR upstream:

- [x] `UPSTREAMING.md` exists at fork root. *(This file; commit 4 of
      the 2026-04-25 scrub.)*
- [x] `.gitignore` covers the 8 Cython build-artifact trees +
      `.coverage`. *(Commit 1 of the 2026-04-25 scrub.)*
- [x] README's `./awlsim-server` / `./quacks7-server` inconsistency
      resolved (F-010). *(Commit 3 of the 2026-04-25 scrub.)*
- [ ] `upstream-pr/bit-width-periphery-combined` rechecked against a
      fresh `upstream/master` fetch — confirm still a clean 2-commit
      delta, no rebase needed.
- [ ] Test run on a clean worktree of the chosen first-offer branch
      (pure-Python path, no QuackS7 layer).
- [ ] Draft issue text for first-contact posted as a local `.md` for
      review before sending.

Non-blockers (walter's top-3 debt hotspots — `cpu.py` 3065 LoC,
`mc7/disasm.py` no-coverage, Cython parallel-build dead code) are
QuackS7-side concerns and do not block upstream offer-back. The
upstream-facing code paths are clean enough; the debt lives in the
fork's additions.

## 7. Change log

| Date       | Author   | Change |
|------------|----------|--------|
| 2026-04-25 | scooter  | Initial `UPSTREAMING.md` seeded per customer upstream-back intent (CUSTOMER_NOTES.md) + walter's awlsim-health-audit.md. Enumerated 6 `upstream-pr/*` branches, flagged 2 as needing rebase-clean, identified `bit-width-periphery-combined` and the SFC clock/RTM stack as offer-ready. |
