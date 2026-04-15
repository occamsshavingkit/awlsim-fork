# QuackS7

**An open-source S7-300/400 compatible SoftPLC, built on awlsim and pyprofibus.**

QuackS7 is a soft PLC that aims to be wire-compatible with Siemens S7-300/400
hardware. It runs STL/AWL programs, speaks the S7comm protocol on TCP/102,
drives PROFIBUS-DP I/O, and presents itself to STEP 7, WinCC, Snap7, and
other clients as if it were a real CPU.

QuackS7 is **not** a simulator. It's a runtime that real industrial
automation programs can target, built by combining and extending several
mature open-source projects rather than starting from scratch.

## Status

Early development. See `docs/` for the project plan and architecture.

## Relationship to awlsim

QuackS7 is a friendly fork of [mbuesch/awlsim](https://github.com/mbuesch/awlsim).
The awlsim STL execution core is the foundation and represents years of
careful, instruction-by-instruction correctness work that would take a year
to recreate. QuackS7 adds:

- **Interrupt OB dispatcher** — real cyclic, time-of-day, time-delay,
  hardware, and async error OBs with full priority-class preemption
- **S7comm protocol server** — TCP/102 compatibility so STEP 7, HMIs, and
  Snap7 can connect directly without a translation layer
- **Missing SFCs and SFBs** — BLKMOV, RDSYSST, RD_SINFO, GET, PUT, BSEND,
  BRCV, DPRD_DAT, RALRM, and the rest of the standard library
- **Hardware/interrupt configuration** via a human-readable YAML file that
  replaces what STEP 7 normally downloads as System Data Blocks
- **Diagnostic buffer** backing SFC 51 RDSYSST, SFC 52 WR_USMSG, and the
  S7comm "Module Information" view
- **Standard PID controllers** (FB 41/42/43) and the full IEC standard library

Generic improvements — new SFCs, new IEC functions, bug fixes — go upstream
to mbuesch/awlsim as PRs. QuackS7-specific code lives in the `quacks7/`
subdirectory and is not mergeable upstream.

The original awlsim README is preserved as `README-awlsim.md`.

## What QuackS7 is for

- Automating tasks that do not have intensive timing requirements, such
  as non-packaging operations in food and beverage plants — process
  control, batch management, utility systems, CIP, fermentation, and
  similar applications where 10–100 ms cycle times are the norm
- Extending the life of legacy S7-400 based automation without new
  Siemens hardware purchases
- Open-source automation enthusiasts running S7 code on Raspberry Pi
  or industrial PCs
- HMI and SCADA developers who need an S7 target for testing without
  keeping a real CPU around
- Educators teaching STL programming who want a free, networkable target
- Researchers studying industrial control protocols who need a controllable
  PLC under test

## What QuackS7 is NOT for

- Safety-rated or certified applications. No F-runtime.
- Redundant applications. No H-pairing.
- PROFINET IO controller applications (v1). DP only for now.
- Applications depending on encrypted/know-how-protected blocks.
- A development environment. Use STEP 7, TIA Portal, or Beremiz for that.

## Loading an existing STEP 7 project

QuackS7 does **not** execute MC7 binary code. STEP 7's block download
format is not supported. The workflow for running an existing STEP 7
project in QuackS7 is:

1. In STEP 7 Simatic Manager, open the project
2. Right-click the program folder → "Generate Source..."
3. Select the blocks to export, name the source file, click OK
4. Copy the resulting `.awl` source file to the machine running QuackS7
5. Load via `quacks7-server --project myproject.awlpro --config quacks7.yaml`

This limitation is unavoidable without a public MC7 decoder. The advantage
is that the AWL source is human-readable and diffable, which is often an
improvement over binary downloads.

## Requirements

- Linux (Ubuntu 22.04+, Debian 12+, or equivalent)
- Python 3.10+
- `python3-pyqt5`, `python3-cffi`, `cython3`, `gcc`, `python3-dev` for
  Cython builds

Windows is supported for the awlsim core but the recommended QuackS7
deployment is on Linux, with optional `PREEMPT_RT` for cycle times below 10 ms.

## Installation (development)

```bash
git clone --recursive https://github.com/quacks7/awlsim.git
cd awlsim
sudo apt install python3-pyqt5 python3-cffi cython3 gcc python3-dev
./maintenance/build.sh
./tests/run.sh
```

## Running a project

```bash
# From the directory containing your .awlpro and quacks7.yaml:
./quacks7-server --project myproject.awlpro --config quacks7.yaml
```

Then connect STEP 7 (or Snap7, or any other S7 client) to TCP port 102.

## Documentation

- [`docs/00-project-overview.md`](docs/00-project-overview.md) — vision, scope, success criteria
- [`docs/01-gap-analysis.md`](docs/01-gap-analysis.md) — what awlsim has, what's missing
- [`docs/02-architecture.md`](docs/02-architecture.md) — component layout, threading, file structure
- [`docs/03-sfc-sfb-priority.md`](docs/03-sfc-sfb-priority.md) — prioritized backlog of system blocks
- [`docs/04-interrupt-dispatcher.md`](docs/04-interrupt-dispatcher.md) — interrupt OB design
- [`docs/05-s7comm-server.md`](docs/05-s7comm-server.md) — S7comm server design
- [`docs/06-s7comm-protocol-v1.md`](docs/06-s7comm-protocol-v1.md) — annotated protocol reference
- [`docs/07-config-schema.md`](docs/07-config-schema.md) — YAML config schema

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the upstream-vs-fork contribution
policy, code style, and how to run tests.

## License

GPLv2+, inherited from awlsim. See [`COPYING.txt`](COPYING.txt).

## Trademark notice

QuackS7 is not a Siemens product and is not endorsed by Siemens. "S7",
"SIMATIC", "STEP 7", and "WinCC" are trademarks of Siemens AG.
QuackS7 claims compatibility with the S7 STL execution model and S7comm
wire protocol, both of which have been publicly reverse-engineered and
documented for over 15 years.
